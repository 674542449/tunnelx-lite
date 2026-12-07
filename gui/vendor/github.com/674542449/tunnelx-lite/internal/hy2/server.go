package hy2

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	hyserver "github.com/apernet/hysteria/core/v2/server"
)

// TargetDialer 抽象主服务端的 DNS 缓存、私网拦截与强制 IPv4 落地出站。
type TargetDialer interface {
	ResolveTarget(ctx context.Context, host, target string) ([]net.IP, int)
	DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error)
}

// WaitLimiter 抽象服务端全局共享带宽限速器。
type WaitLimiter interface {
	Wait(ctx context.Context, n int) error
}

// ServerConfig 配置独立的 Hysteria 2 (UDP/QUIC) 服务端。
type ServerConfig struct {
	Listen         string
	Network        string // "", "udp4", "udp6"
	Password       string
	Obfs           string // 可选："" 或 "salamander"
	ObfsPassword   string
	Certificates   []tls.Certificate
	Dialer         TargetDialer
	DialTimeout    time.Duration
	UDPIdleTimeout time.Duration
	MaxStreams     int
	BandwidthLimit int64
	Limiter        WaitLimiter
	UpLimiter      WaitLimiter
	DownLimiter    WaitLimiter
	ActiveCounter  *atomic.Int64
	Uploaded       *atomic.Int64
	Downloaded     *atomic.Int64
}

// Server 封装独立的 Hysteria 2 QUIC 代理服务端。
type Server struct {
	cfg      ServerConfig
	srv      hyserver.Server
	pktConn  net.PacketConn
	addr     net.Addr
	slots    chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	closedMu sync.Mutex
	closed   bool
}

// NewServer 校验配置并绑定 Hysteria 2 UDP 监听端口。
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Password == "" {
		return nil, errors.New("hy2: server password is required")
	}
	if len(cfg.Certificates) == 0 {
		return nil, errors.New("hy2: TLS certificate is required")
	}
	if cfg.Dialer == nil {
		return nil, errors.New("hy2: target dialer is required")
	}
	if cfg.Listen == "" {
		return nil, errors.New("hy2: listen address is required")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.UDPIdleTimeout <= 0 {
		cfg.UDPIdleTimeout = 60 * time.Second
	}
	if cfg.UDPIdleTimeout < 2*time.Second {
		cfg.UDPIdleTimeout = 2 * time.Second
	}
	if cfg.UDPIdleTimeout > 600*time.Second {
		cfg.UDPIdleTimeout = 600 * time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 1024
	}
	if cfg.UpLimiter == nil {
		cfg.UpLimiter = cfg.Limiter
	}
	if cfg.DownLimiter == nil {
		cfg.DownLimiter = cfg.Limiter
	}
	udpNet := "udp"
	switch cfg.Network {
	case "tcp4", "udp4":
		udpNet = "udp4"
	case "tcp6", "udp6":
		udpNet = "udp6"
	}
	rawPC, err := net.ListenPacket(udpNet, cfg.Listen)
	if err != nil {
		return nil, err
	}
	if uc, ok := rawPC.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 << 20)
		_ = uc.SetWriteBuffer(8 << 20)
	}
	pc := rawPC
	if cfg.Obfs == "salamander" {
		if cfg.ObfsPassword == "" {
			_ = rawPC.Close()
			return nil, errors.New("hy2: salamander obfs requires obfs password")
		}
		pc = newSalamanderPacketConn(rawPC, cfg.ObfsPassword)
	} else if cfg.Obfs != "" {
		_ = rawPC.Close()
		return nil, errors.New("hy2: unsupported obfs type")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:     cfg,
		pktConn: pc,
		addr:    rawPC.LocalAddr(),
		slots:   make(chan struct{}, cfg.MaxStreams),
		ctx:     ctx,
		cancel:  cancel,
	}

	var bwCfg hyserver.BandwidthConfig
	if cfg.BandwidthLimit > 0 && cfg.UpLimiter == nil && cfg.DownLimiter == nil {
		// 仅在未配置外层共享限速器时启用 Hysteria 内置 BandwidthConfig，避免双层限速冲突
		lim := uint64(max(int64(65536), cfg.BandwidthLimit))
		bwCfg = hyserver.BandwidthConfig{MaxTx: lim, MaxRx: lim}
	}

	hySrv, err := hyserver.NewServer(&hyserver.Config{
		TLSConfig: hyserver.TLSConfig{
			Certificates: cfg.Certificates,
		},
		Conn:           pc,
		Outbound:       &hyOutbound{s: s},
		Authenticator:  &hyAuth{pass: []byte(cfg.Password)},
		BandwidthConfig: bwCfg,
		UDPIdleTimeout: cfg.UDPIdleTimeout,
		MasqHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}),
	})
	if err != nil {
		cancel()
		_ = pc.Close()
		return nil, err
	}
	s.srv = hySrv
	return s, nil
}

// Addr 返回实际绑定的本地 UDP 地址。
func (s *Server) Addr() net.Addr { return s.addr }

// Serve 阻塞服务入站 Hysteria 2 连接直至 Close 或 ctx 取消。
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stop()
	err := s.srv.Serve()
	if ctx.Err() != nil {
		return nil
	}
	s.closedMu.Lock()
	closed := s.closed
	s.closedMu.Unlock()
	if closed {
		return nil
	}
	return err
}

// Close 关闭 Hysteria 2 服务端及其底层 UDP 套接字。
func (s *Server) Close() error {
	s.closedMu.Lock()
	if s.closed {
		s.closedMu.Unlock()
		return nil
	}
	s.closed = true
	s.closedMu.Unlock()
	s.cancel()
	return s.srv.Close()
}

type hyAuth struct {
	pass []byte
}

func (a *hyAuth) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if subtle.ConstantTimeCompare([]byte(auth), a.pass) == 1 {
		return true, "owner"
	}
	return false, ""
}

type hyOutbound struct {
	s *Server
}

func (o *hyOutbound) TCP(_ *hyserver.RequestInfo, reqAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(reqAddr)
	if err != nil || host == "" {
		return nil, errors.New("invalid target address")
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return nil, errors.New("invalid target port")
	}
	select {
	case o.s.slots <- struct{}{}:
	default:
		return nil, errors.New("server busy")
	}
	dialCtx, cancel := context.WithTimeout(o.s.ctx, o.s.cfg.DialTimeout)
	defer cancel()
	ips, status := o.s.cfg.Dialer.ResolveTarget(dialCtx, host, reqAddr)
	if status != 0 || len(ips) == 0 {
		<-o.s.slots
		return nil, errors.New("target resolution rejected")
	}
	upstream, err := o.s.cfg.Dialer.DialTargetTCP(dialCtx, ips, portStr)
	if err != nil {
		<-o.s.slots
		return nil, err
	}
	if o.s.cfg.ActiveCounter != nil {
		o.s.cfg.ActiveCounter.Add(1)
	}
	return &meteredConn{
		Conn:        upstream,
		ctx:         o.s.ctx,
		upLimiter:   o.s.cfg.UpLimiter,
		downLimiter: o.s.cfg.DownLimiter,
		slots:       o.s.slots,
		active:      o.s.cfg.ActiveCounter,
		uploaded:    o.s.cfg.Uploaded,
		downloaded:  o.s.cfg.Downloaded,
	}, nil
}

func (o *hyOutbound) CheckUDP(_ *hyserver.RequestInfo, reqAddr string) error {
	host, portStr, err := net.SplitHostPort(reqAddr)
	if err != nil || host == "" {
		return errors.New("invalid udp target")
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return errors.New("invalid udp port")
	}
	ctx, cancel := context.WithTimeout(o.s.ctx, o.s.cfg.DialTimeout)
	defer cancel()
	ips, status := o.s.cfg.Dialer.ResolveTarget(ctx, host, reqAddr)
	if status != 0 || len(ips) == 0 {
		return errors.New("udp target forbidden")
	}
	return nil
}

func (o *hyOutbound) UDP(info *hyserver.RequestInfo, reqAddr string) (hyserver.UDPConn, error) {
	if reqAddr != "" {
		if err := o.CheckUDP(info, reqAddr); err != nil {
			return nil, err
		}
	}
	select {
	case o.s.slots <- struct{}{}:
	default:
		return nil, errors.New("server busy")
	}
	// 出站落地强制 IPv4-only 全锥形 UDP 套接字，防止 IPv6 泄露
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		<-o.s.slots
		return nil, err
	}
	if o.s.cfg.ActiveCounter != nil {
		o.s.cfg.ActiveCounter.Add(1)
	}
	return &hyUDPOutboundConn{
		uc: uc,
		s:  o.s,
	}, nil
}

type meteredConn struct {
	net.Conn
	ctx         context.Context
	upLimiter   WaitLimiter
	downLimiter WaitLimiter
	slots       chan struct{}
	active      *atomic.Int64
	uploaded    *atomic.Int64
	downloaded  *atomic.Int64
	closeOnce   sync.Once
}

func (c *meteredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		if c.downLimiter != nil {
			if werr := c.downLimiter.Wait(c.ctx, n); werr != nil {
				return n, werr
			}
		}
		if c.downloaded != nil {
			c.downloaded.Add(int64(n))
		}
	}
	return n, err
}

func (c *meteredConn) Write(b []byte) (int, error) {
	if len(b) > 0 && c.upLimiter != nil {
		if err := c.upLimiter.Wait(c.ctx, len(b)); err != nil {
			return 0, err
		}
	}
	n, err := c.Conn.Write(b)
	if n > 0 && c.uploaded != nil {
		c.uploaded.Add(int64(n))
	}
	return n, err
}

func (c *meteredConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.slots != nil {
			<-c.slots
		}
		if c.active != nil {
			c.active.Add(-1)
		}
		err = c.Conn.Close()
	})
	return err
}

type hyUDPOutboundConn struct {
	uc        *net.UDPConn
	s         *Server
	closeOnce sync.Once
}

func (c *hyUDPOutboundConn) ReadFrom(b []byte) (int, string, error) {
	n, addr, err := c.uc.ReadFromUDP(b)
	if n > 0 {
		if c.s.cfg.DownLimiter != nil {
			if werr := c.s.cfg.DownLimiter.Wait(c.s.ctx, n); werr != nil {
				return n, "", werr
			}
		}
		if c.s.cfg.Downloaded != nil {
			c.s.cfg.Downloaded.Add(int64(n))
		}
	}
	if addr == nil {
		return n, "", err
	}
	return n, addr.String(), err
}

func (c *hyUDPOutboundConn) WriteTo(b []byte, addr string) (int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return 0, errors.New("invalid udp destination")
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return 0, errors.New("invalid udp port")
	}
	dialCtx, cancel := context.WithTimeout(c.s.ctx, c.s.cfg.DialTimeout)
	ips, status := c.s.cfg.Dialer.ResolveTarget(dialCtx, host, addr)
	cancel()
	if status != 0 || len(ips) == 0 {
		return 0, errors.New("udp target forbidden")
	}
	var dstIP net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			dstIP = v4
			break
		}
	}
	if dstIP == nil {
		return 0, errors.New("no IPv4 target for udp")
	}
	if len(b) > 0 && c.s.cfg.UpLimiter != nil {
		if werr := c.s.cfg.UpLimiter.Wait(c.s.ctx, len(b)); werr != nil {
			return 0, werr
		}
	}
	n, err := c.uc.WriteToUDP(b, &net.UDPAddr{IP: dstIP, Port: pNum})
	if n > 0 && c.s.cfg.Uploaded != nil {
		c.s.cfg.Uploaded.Add(int64(n))
	}
	return n, err
}

func (c *hyUDPOutboundConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.s.slots != nil {
			<-c.s.slots
		}
		if c.s.cfg.ActiveCounter != nil {
			c.s.cfg.ActiveCounter.Add(-1)
		}
		err = c.uc.Close()
	})
	return err
}
