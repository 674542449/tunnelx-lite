package hy2

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	hyclient "github.com/apernet/hysteria/core/v2/client"
	hyerrors "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/quic-go"
)

// ClientConfig 配置 Hysteria 2 客户端。
type ClientConfig struct {
	ServerIP     string
	Port         int
	Password     string
	ServerName   string
	PinSHA256    string
	Insecure     bool
	Obfs         string
	ObfsPassword string
	UpMbps       int
	DownMbps     int
	Control      func(network, address string, c syscall.RawConn) error
}

type hyDial struct {
	done chan struct{}
	hc   hyclient.Client
	err  error
}

// Client 管理长生命周期的 Hysteria 2 HTTP/3 + QUIC 连接会话并支持自动重连与 TCP/UDP 转发。
type Client struct {
	cfg      ClientConfig
	pinHex   string
	mu       sync.Mutex
	hc       hyclient.Client
	inflight *hyDial
	epoch    uint64
	closed   bool
	dials    atomic.Int64
}

// NewClient 校验配置并创建 Hysteria 2 客户端实例（延迟至首次建流或显式 Probe 时拨号）。
func NewClient(cfg ClientConfig) (*Client, error) {
	ip := net.ParseIP(strings.TrimSpace(cfg.ServerIP))
	if ip == nil {
		return nil, errors.New("hy2: invalid literal server_ip")
	}
	if cfg.Port < 1 || cfg.Port > 65535 || cfg.Password == "" {
		return nil, errors.New("hy2: invalid endpoint or password")
	}
	if cfg.Obfs != "" && cfg.Obfs != "salamander" {
		return nil, errors.New("hy2: unsupported obfs type")
	}
	if cfg.Obfs == "salamander" && cfg.ObfsPassword == "" {
		return nil, errors.New("hy2: salamander obfs requires password")
	}
	var pinHex string
	if strings.TrimSpace(cfg.PinSHA256) != "" {
		norm, err := config.NormalizePinSHA256(cfg.PinSHA256)
		if err != nil {
			return nil, err
		}
		pinHex = norm
	}
	return &Client{
		cfg:    cfg,
		pinHex: pinHex,
	}, nil
}

func (c *Client) DialCount() int64 { return c.dials.Load() }

func (c *Client) buildCoreConfig() (*hyclient.Config, error) {
	ip := net.ParseIP(strings.TrimSpace(c.cfg.ServerIP))
	if ip == nil {
		return nil, errors.New("hy2: invalid server IP")
	}
	sni := strings.TrimSpace(c.cfg.ServerName)
	if sni == "" {
		sni = ip.String()
	}
	tlsCfg := hyclient.TLSConfig{
		ServerName: sni,
	}
	if c.pinHex != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = config.VerifyTLSCertPin(c.pinHex)
	} else if c.cfg.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	var bw hyclient.BandwidthConfig
	if c.cfg.UpMbps > 0 {
		bw.MaxTx = uint64(c.cfg.UpMbps) * 125000
	}
	if c.cfg.DownMbps > 0 {
		bw.MaxRx = uint64(c.cfg.DownMbps) * 125000
	}

	udpNet := "udp4"
	if ip.To4() == nil {
		udpNet = "udp6"
	}

	return &hyclient.Config{
		ConnFactory: &controlledUDPFactory{
			udpNet:       udpNet,
			serverAddr:   net.JoinHostPort(ip.String(), strconv.Itoa(c.cfg.Port)),
			control:      c.cfg.Control,
			obfs:         c.cfg.Obfs,
			obfsPassword: c.cfg.ObfsPassword,
		},
		ServerAddr:       &net.UDPAddr{IP: ip, Port: c.cfg.Port},
		Auth:             c.cfg.Password,
		TLSConfig:        tlsCfg,
		BandwidthConfig:  bw,
		FastOpen:         true,
	}, nil
}

type controlledUDPFactory struct {
	udpNet       string
	serverAddr   string
	control      func(network, address string, c syscall.RawConn) error
	obfs         string
	obfsPassword string
}

func (f *controlledUDPFactory) New(addr net.Addr) (net.PacketConn, error) {
	var ctrl func(network, address string, c syscall.RawConn) error
	if f.control != nil {
		targetAddr := f.serverAddr
		if targetAddr == "" && addr != nil {
			targetAddr = addr.String()
		}
		ctrl = func(network, _ string, c syscall.RawConn) error {
			return f.control(network, targetAddr, c)
		}
	}
	lc := net.ListenConfig{Control: ctrl}
	pc, err := lc.ListenPacket(context.Background(), f.udpNet, "")
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 << 20)
		_ = uc.SetWriteBuffer(4 << 20)
	}
	if f.obfs == "salamander" {
		return newSalamanderPacketConn(pc, f.obfsPassword), nil
	}
	return pc, nil
}

func (c *Client) ensureSession(ctx context.Context) (hyclient.Client, error) {
	for round := 0; round < 3; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if c.hc != nil {
			hc := c.hc
			c.mu.Unlock()
			return hc, nil
		}
		if c.inflight != nil {
			wait := c.inflight
			c.mu.Unlock()
			select {
			case <-wait.done:
				if wait.err != nil {
					if errors.Is(wait.err, context.Canceled) && ctx.Err() == nil {
						continue
					}
					return nil, wait.err
				}
				return wait.hc, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		coreCfg, err := c.buildCoreConfig()
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		wait := &hyDial{done: make(chan struct{})}
		epoch := c.epoch
		c.inflight = wait
		c.mu.Unlock()

		go func() {
			hc, _, derr := hyclient.NewClient(coreCfg)
			c.mu.Lock()
			if c.inflight == wait {
				c.inflight = nil
			}
			if derr != nil {
				c.mu.Unlock()
				wait.err = unwrapCertPinError(derr)
				close(wait.done)
				return
			}
			if c.closed || c.epoch != epoch {
				c.mu.Unlock()
				_ = hc.Close()
				if c.closed {
					wait.err = net.ErrClosed
				} else {
					wait.err = context.Canceled
				}
				close(wait.done)
				return
			}
			c.hc = hc
			c.dials.Add(1)
			c.mu.Unlock()
			wait.hc = hc
			close(wait.done)
		}()

		select {
		case <-wait.done:
			if wait.err != nil {
				if errors.Is(wait.err, context.Canceled) && ctx.Err() == nil {
					continue
				}
				return nil, wait.err
			}
			return wait.hc, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, net.ErrClosed
}

func (c *Client) invalidate(old hyclient.Client) {
	c.mu.Lock()
	if c.hc == old {
		c.hc = nil
	}
	c.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

func unwrapCertPinError(err error) error {
	var pinErr *config.CertPinError
	if errors.As(err, &pinErr) {
		return pinErr
	}
	var ce hyerrors.ConnectError
	if errors.As(err, &ce) && ce.Err != nil {
		var nestedPin *config.CertPinError
		if errors.As(ce.Err, &nestedPin) {
			return nestedPin
		}
		var te *quic.TransportError
		if errors.As(ce.Err, &te) && (strings.Contains(te.ErrorMessage, "certificate SHA-256 fingerprint mismatch") || strings.Contains(te.ErrorMessage, "server certificate") || strings.Contains(te.ErrorMessage, "pin verification")) {
			return &config.CertPinError{Msg: te.ErrorMessage}
		}
		if strings.Contains(ce.Err.Error(), "certificate SHA-256 fingerprint mismatch") || strings.Contains(ce.Err.Error(), "pin verification") || strings.Contains(ce.Err.Error(), "expired or not yet valid") {
			return &config.CertPinError{Msg: ce.Err.Error()}
		}
	}
	if strings.Contains(err.Error(), "certificate SHA-256 fingerprint mismatch") || strings.Contains(err.Error(), "pin verification") || strings.Contains(err.Error(), "expired or not yet valid") {
		return &config.CertPinError{Msg: err.Error()}
	}
	return err
}

// Probe 执行一次独立的 QUIC + HTTP/3 + CertPin 握手认证与 RTT 测量。
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	coreCfg, err := c.buildCoreConfig()
	if err != nil {
		return 0, err
	}
	started := time.Now()
	type res struct {
		hc  hyclient.Client
		err error
	}
	ch := make(chan res, 1)
	go func() {
		hc, _, derr := hyclient.NewClient(coreCfg)
		ch <- res{hc: hc, err: derr}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return 0, unwrapCertPinError(r.err)
		}
		_ = r.hc.Close()
		return max(time.Millisecond, time.Since(started)), nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.hc != nil {
				_ = r.hc.Close()
			}
		}()
		return 0, ctx.Err()
	}
}

// CheckHealth 优先复用现有 Hysteria 2 QUIC 连接发送轻量探活请求（0 新增握手），
// 仅在无连接或连接失效时重建并测得 RTT。
func (c *Client) CheckHealth(ctx context.Context) (time.Duration, error) {
	c.mu.Lock()
	hc := c.hc
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if hc != nil {
		started := time.Now()
		st, err := c.openTCPOnce(ctx, hc, "127.0.0.1:9")
		if err == nil {
			var buf [1]byte
			dl := time.Now().Add(4 * time.Second)
			if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
				dl = ctxDL
			}
			_ = st.SetReadDeadline(dl)
			_, rerr := st.Read(buf[:])
			_ = st.Close()
			var de hyerrors.DialError
			if errors.As(rerr, &de) || rerr == nil {
				return max(time.Millisecond, time.Since(started)), nil
			}
		}
		c.invalidate(hc)
	}
	started := time.Now()
	if _, err := c.ensureSession(ctx); err != nil {
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

func (c *Client) openTCPOnce(ctx context.Context, hc hyclient.Client, target string) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		conn, err := hc.TCP(target)
		ch <- res{conn: conn, err: err}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// OpenTCP 通过当前活跃 Hysteria 2 QUIC 会话打开一条目标 TCP 流。
func (c *Client) OpenTCP(ctx context.Context, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("hy2: invalid target")
	}
	for attempt := 0; attempt < 2; attempt++ {
		hc, err := c.ensureSession(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := c.openTCPOnce(ctx, hc, target)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ce hyerrors.ClosedError
		var se *quic.StreamLimitReachedError
		if errors.As(err, &se) {
			return nil, err
		}
		if errors.As(err, &ce) || attempt == 0 {
			c.invalidate(hc)
			continue
		}
		return nil, err
	}
	return nil, net.ErrClosed
}

// UDPStream 实现客户端到指定目标地址的 QUIC Datagram UDP 报文收发。
type UDPStream struct {
	hy      hyclient.HyUDPConn
	target  string
	recvCh  chan udpRecvItem
	done    chan struct{}
	once    sync.Once
	hyOnce  sync.Once
}

type udpRecvItem struct {
	data []byte
	err  error
}

// OpenUDP 通过活跃 Hysteria 2 QUIC 会话打开原生 UDP 转发通道。
func (c *Client) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("hy2: invalid udp target")
	}
	for attempt := 0; attempt < 2; attempt++ {
		hc, err := c.ensureSession(ctx)
		if err != nil {
			return nil, err
		}
		hyUDP, err := hc.UDP()
		if err == nil {
			s := &UDPStream{
				hy:     hyUDP,
				target: target,
				recvCh: make(chan udpRecvItem, 64),
				done:   make(chan struct{}),
			}
			go s.recvLoop()
			return s, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c.invalidate(hc)
	}
	return nil, net.ErrClosed
}

func (s *UDPStream) recvLoop() {
	for {
		data, _, err := s.hy.Receive()
		if err != nil {
			select {
			case s.recvCh <- udpRecvItem{err: err}:
			case <-s.done:
			}
			s.closeDone()
			return
		}
		cp := append([]byte(nil), data...)
		select {
		case s.recvCh <- udpRecvItem{data: cp}:
		case <-s.done:
			return
		}
	}
}

func (s *UDPStream) closeDone() {
	s.once.Do(func() {
		close(s.done)
	})
}

func (s *UDPStream) Send(b []byte) error {
	return s.hy.Send(b, s.target)
}

func (s *UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case item := <-s.recvCh:
		return item.data, item.err
	case <-s.done:
		// 优先排空缓冲中可能残余的最后一条错误或数据包
		select {
		case item := <-s.recvCh:
			return item.data, item.err
		default:
		}
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *UDPStream) Close() error {
	s.closeDone()
	var err error
	s.hyOnce.Do(func() {
		err = s.hy.Close()
	})
	return err
}

// ResetCarriers 关闭当前 QUIC 会话以便在物理网卡切换时立即重建连接。
func (c *Client) ResetCarriers() {
	c.mu.Lock()
	c.epoch++
	c.inflight = nil
	hc := c.hc
	c.hc = nil
	c.mu.Unlock()
	if hc != nil {
		_ = hc.Close()
	}
}

// Close 永久关闭 Hysteria 2 客户端。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.epoch++
	c.inflight = nil
	hc := c.hc
	c.hc = nil
	c.mu.Unlock()
	if hc != nil {
		return hc.Close()
	}
	return nil
}

// NormalizeAddress 规范化端口字符串检查。
func NormalizeAddress(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
