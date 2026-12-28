package anytls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	singanytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// TargetDialer 抽象主服务端的 DNS 缓存、私网拦截与强制 IPv4 落地出站。
type TargetDialer interface {
	ResolveTarget(ctx context.Context, host, target string) ([]net.IP, int)
	DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error)
	DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error)
}

// WaitLimiter 抽象服务端全局共享带宽限速器。
type WaitLimiter interface {
	Wait(ctx context.Context, n int) error
}

// ServerConfig 配置独立端口的 AnyTLS 服务端。
type ServerConfig struct {
	Listen        string
	Network       string // "", "tcp4", "tcp6"
	Password      string
	Certificates  []tls.Certificate
	Dialer        TargetDialer
	DialTimeout   time.Duration
	IdleTimeout   time.Duration
	MaxStreams    int
	Limiter       WaitLimiter
	UpLimiter     WaitLimiter
	DownLimiter   WaitLimiter
	ActiveCounter *atomic.Int64
	Uploaded      *atomic.Int64
	Downloaded    *atomic.Int64
}

// Server 实现独立 TCP 端口上的 AnyTLS（TLS 1.3 + 自适应填充 + 连接复用）服务端。
type Server struct {
	cfg      ServerConfig
	ln       net.Listener
	tlsCfg   *tls.Config
	svc      *singanytls.Service
	slots    chan struct{}
	hsSlots  chan struct{}
	connSem  chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	closedMu sync.Mutex
	closed   bool
	conns    map[net.Conn]struct{}
}

// NewServer 校验配置并绑定 AnyTLS TCP 监听端口。
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Password == "" || len(cfg.Certificates) == 0 || cfg.Dialer == nil || cfg.Listen == "" {
		return nil, errors.New("anytls: incomplete server configuration")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 1024
	}
	netName := cfg.Network
	if netName == "" {
		netName = "tcp"
	}
	ln, err := net.Listen(netName, cfg.Listen)
	if err != nil {
		return nil, err
	}

	if cfg.UpLimiter == nil {
		cfg.UpLimiter = cfg.Limiter
	}
	if cfg.DownLimiter == nil {
		cfg.DownLimiter = cfg.Limiter
	}
	ctx, cancel := context.WithCancel(context.Background())
	maxConns := max(512, cfg.MaxStreams*2)
	s := &Server{
		cfg: cfg,
		ln:  ln,
		tlsCfg: &tls.Config{
			Certificates: cfg.Certificates,
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		},
		slots:   make(chan struct{}, cfg.MaxStreams),
		hsSlots: make(chan struct{}, 128),
		connSem: make(chan struct{}, maxConns),
		ctx:     ctx,
		cancel:  cancel,
		conns:   make(map[net.Conn]struct{}),
	}

	svc, err := singanytls.NewService(singanytls.ServiceConfig{
		PaddingScheme: padding.DefaultPaddingScheme,
		Users: []singanytls.User{
			{Name: "owner", Password: cfg.Password},
		},
		Handler: &anyHandler{s: s},
		Logger:  logger.NOP(),
	})
	if err != nil {
		cancel()
		_ = ln.Close()
		return nil, err
	}
	s.svc = svc
	return s, nil
}

// Addr 返回实际绑定的本地 TCP 地址。
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve 阻塞接收并处理 AnyTLS 连接直至 Close 或 ctx 取消。
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stop()
	for {
		raw, err := s.ln.Accept()
		if err != nil {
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
		if tcp, ok := raw.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		}
		select {
		case s.hsSlots <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		go s.handleConn(raw)
	}
}

func (s *Server) trackConn(c net.Conn) bool {
	s.closedMu.Lock()
	defer s.closedMu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.closedMu.Lock()
	delete(s.conns, c)
	s.closedMu.Unlock()
}

type authTimeoutConn struct {
	net.Conn
	authDone    atomic.Bool
	authBytes   atomic.Int64
	authTimeout time.Duration
	idleTimeout time.Duration
}

func (c *authTimeoutConn) Read(b []byte) (int, error) {
	if !c.authDone.Load() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.authTimeout))
	} else if c.idleTimeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	}
	n, err := c.Conn.Read(b)
	if n > 0 && !c.authDone.Load() {
		if c.authBytes.Add(int64(n)) >= 34 {
			c.authDone.Store(true)
			_ = c.Conn.SetReadDeadline(time.Time{})
		}
	}
	return n, err
}

func (s *Server) handleConn(raw net.Conn) {
	select {
	case s.connSem <- struct{}{}:
		defer func() { <-s.connSem }()
	default:
		<-s.hsSlots
		_ = raw.Close()
		return
	}

	tlsConn := tls.Server(raw, s.tlsCfg)
	hsCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	stopClose := context.AfterFunc(hsCtx, func() { _ = raw.Close() })
	err := tlsConn.HandshakeContext(hsCtx)
	hsTimedOut := !stopClose()
	cancel()
	<-s.hsSlots
	if err != nil || hsTimedOut {
		_ = tlsConn.Close()
		return
	}

	managed := &authTimeoutConn{
		Conn:        tlsConn,
		authTimeout: 15 * time.Second,
		idleTimeout: max(s.cfg.IdleTimeout, 90*time.Second),
	}
	if !s.trackConn(managed) {
		_ = managed.Close()
		return
	}
	defer func() {
		s.untrackConn(managed)
		_ = managed.Close()
	}()

	src := M.SocksaddrFromNet(raw.RemoteAddr())
	_ = s.svc.NewConnection(s.ctx, managed, src, nil)
}

// Close 关闭 AnyTLS 服务端监听并立即终止所有在途会话。
func (s *Server) Close() error {
	s.closedMu.Lock()
	if s.closed {
		s.closedMu.Unlock()
		return nil
	}
	s.closed = true
	list := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		list = append(list, c)
	}
	clear(s.conns)
	s.closedMu.Unlock()
	s.cancel()
	err := s.ln.Close()
	for _, c := range list {
		_ = c.Close()
	}
	return err
}

type anyHandler struct {
	s *Server
}

type handshakeReporter interface {
	HandshakeFailure(err error) error
	HandshakeSuccess() error
}

func (h *anyHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	select {
	case h.s.slots <- struct{}{}:
		defer func() { <-h.s.slots }()
	default:
		if r, ok := conn.(handshakeReporter); ok {
			_ = r.HandshakeFailure(errors.New("server busy"))
		}
		return
	}

	if isUoT, isV2 := isUoTDestination(destination); isUoT {
		h.serveUoT(ctx, conn, isV2)
		return
	}

	host := destination.AddrString()
	portStr := strconv.Itoa(int(destination.Port))
	if host == "" || destination.Port == 0 {
		if r, ok := conn.(handshakeReporter); ok {
			_ = r.HandshakeFailure(errors.New("invalid target"))
		}
		return
	}
	target := net.JoinHostPort(host, portStr)

	dialCtx, cancel := context.WithTimeout(ctx, h.s.cfg.DialTimeout)
	ips, status := h.s.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	if status != 0 || len(ips) == 0 {
		cancel()
		if r, ok := conn.(handshakeReporter); ok {
			_ = r.HandshakeFailure(errors.New("forbidden_private_target"))
		}
		return
	}
	upstream, err := h.s.cfg.Dialer.DialTargetTCP(dialCtx, ips, portStr)
	cancel()
	if err != nil {
		if r, ok := conn.(handshakeReporter); ok {
			_ = r.HandshakeFailure(err)
		}
		return
	}
	defer upstream.Close()

	if r, ok := conn.(handshakeReporter); ok {
		if err := r.HandshakeSuccess(); err != nil {
			return
		}
	}

	if h.s.cfg.ActiveCounter != nil {
		h.s.cfg.ActiveCounter.Add(1)
		defer h.s.cfg.ActiveCounter.Add(-1)
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	idle := h.s.cfg.IdleTimeout

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		rerr := h.copyLimited(ctx, upstream, conn, h.s.cfg.UpLimiter, h.s.cfg.Uploaded, idle, &lastActive)
		if errors.Is(rerr, io.EOF) {
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = upstream.Close()
	}()

	downErr := h.copyLimited(ctx, conn, upstream, h.s.cfg.DownLimiter, h.s.cfg.Downloaded, idle, &lastActive)
	if errors.Is(downErr, io.EOF) {
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			// AnyTLS *session.Stream 不支持半关闭，直接关闭以发送 cmdFIN 避免客户端与服务端互等 30s
			_ = conn.Close()
		}
	} else {
		_ = conn.Close()
	}

	select {
	case <-upDone:
	case <-time.After(30 * time.Second):
		_ = upstream.Close()
		_ = conn.Close()
	case <-ctx.Done():
		_ = upstream.Close()
		_ = conn.Close()
	}
}

func (h *anyHandler) copyLimited(ctx context.Context, dst io.Writer, src io.Reader, limiter WaitLimiter, counter *atomic.Int64, idle time.Duration, lastActive *atomic.Int64) error {
	buf := make([]byte, 32<<10)
	rd, hasRD := src.(interface{ SetReadDeadline(time.Time) error })
	for {
		if hasRD && idle > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if limiter != nil {
				if werr := limiter.Wait(ctx, n); werr != nil {
					return werr
				}
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
			lastActive.Store(time.Now().UnixNano())
			if counter != nil {
				counter.Add(int64(n))
			}
		}
		if rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() && idle > 0 && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
				continue
			}
			return rerr
		}
	}
}
