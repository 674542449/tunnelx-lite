package anytls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	singanytls "github.com/anytls/sing-anytls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	utls "github.com/xtls/utls"
)

// ClientConfig 配置 AnyTLS 客户端。
type ClientConfig struct {
	ServerIP       string
	TargetHost     string
	Port           int
	Password       string
	ServerName     string
	PinSHA256      string
	Insecure       bool
	ConnectTimeout time.Duration
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Client 管理带连接池复用与自适应填充的 AnyTLS 客户端。
type Client struct {
	cfg    ClientConfig
	pinHex string
	mu     sync.Mutex
	ac     *singanytls.Client
	closed bool
	dials  atomic.Int64
}

// NewClient 校验配置并创建 AnyTLS 客户端实例。
func NewClient(cfg ClientConfig) (*Client, error) {
	hasHost := net.ParseIP(strings.TrimSpace(cfg.ServerIP)) != nil || (cfg.DialContext != nil && strings.TrimSpace(cfg.TargetHost) != "")
	if !hasHost {
		return nil, errors.New("anytls: invalid literal server_ip")
	}
	if cfg.Port < 1 || cfg.Port > 65535 || cfg.Password == "" {
		return nil, errors.New("anytls: invalid endpoint or password")
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 12 * time.Second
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

func (c *Client) dialTLS(ctx context.Context) (net.Conn, error) {
	dialCtx := ctx
	if _, ok := dialCtx.Deadline(); !ok {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(dialCtx, c.cfg.ConnectTimeout)
		defer cancel()
	}
	host := strings.TrimSpace(c.cfg.ServerIP)
	if host == "" {
		host = strings.TrimSpace(c.cfg.TargetHost)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(c.cfg.Port))
	var raw net.Conn
	var err error
	if c.cfg.DialContext != nil {
		raw, err = c.cfg.DialContext(dialCtx, "tcp", addr)
	} else {
		nd := &net.Dialer{
			KeepAlive: 30 * time.Second,
			Control:   c.cfg.Control,
		}
		raw, err = nd.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetReadBuffer(8 << 20)
		_ = tcp.SetWriteBuffer(4 << 20)
	}

	rawSNI := strings.TrimSpace(c.cfg.ServerName)
	sni := rawSNI
	// 按 AnyTLS 规范：若 sni 为 IP 字面量则不在 TLS ClientHello 中发送 SNI 扩展
	if net.ParseIP(sni) != nil {
		sni = ""
	}

	if c.pinHex != "" || c.cfg.Insecure {
		ucfg := &utls.Config{
			ServerName:         sni,
			NextProtos:         []string{"h2", "http/1.1"},
			MinVersion:         utls.VersionTLS12,
			InsecureSkipVerify: true,
		}
		if c.pinHex != "" {
			ucfg.VerifyPeerCertificate = config.VerifyTLSCertPin(c.pinHex)
		}
		uc := utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		if err := uc.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		c.dials.Add(1)
		return uc, nil
	}

	// 公信 CA 模式下（无 pin 且 insecure=0），若服务端证书为 IP SAN，需向 crypto/tls 保留 ServerName 以通过主体校验
	tlsServerName := sni
	if tlsServerName == "" {
		tlsServerName = rawSNI
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: tlsServerName,
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(dialCtx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	c.dials.Add(1)
	return tc, nil
}

func (c *Client) ensureClient() (*singanytls.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.ac != nil {
		return c.ac, nil
	}
	ac, err := singanytls.NewClient(context.Background(), singanytls.ClientConfig{
		Password:                 c.cfg.Password,
		IdleSessionCheckInterval: 30 * time.Second,
		IdleSessionTimeout:       45 * time.Second,
		MinIdleSession:           1,
		DialOut:                  c.dialTLS,
		Logger:                   logger.NOP(),
	})
	if err != nil {
		return nil, err
	}
	c.ac = ac
	return ac, nil
}

func verifyAuthStream(ctx context.Context, ac *singanytls.Client) error {
	st, err := ac.CreateProxy(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		return err
	}
	defer st.Close()
	dl := time.Now().Add(6 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = st.SetReadDeadline(dl)
	var buf [1]byte
	_, rerr := st.Read(buf[:])
	if rerr != nil && (strings.Contains(rerr.Error(), "forbidden_private_target") || strings.HasPrefix(rerr.Error(), "remote:")) {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if rerr != nil {
		return errors.New("anytls: authentication failed or connection rejected: " + rerr.Error())
	}
	return nil
}

// Probe 执行一次独立的 TLS + CertPin + AnyTLS 密码校验探活并测量往返延迟。
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	probeClient, err := NewClient(c.cfg)
	if err != nil {
		return 0, err
	}
	ac, err := singanytls.NewClient(ctx, singanytls.ClientConfig{
		Password:     probeClient.cfg.Password,
		DisableReuse: true,
		DialOut:      probeClient.dialTLS,
		Logger:       logger.NOP(),
	})
	if err != nil {
		return 0, err
	}
	defer ac.Close()

	started := time.Now()
	if err := verifyAuthStream(ctx, ac); err != nil {
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

// CheckHealth 优先复用活跃 AnyTLS 会话执行轻量探测（0 新增 TLS 握手），死会话失败时自动重置重建重试一次。
func (c *Client) CheckHealth(ctx context.Context) (time.Duration, error) {
	ac, err := c.ensureClient()
	if err != nil {
		return 0, err
	}
	started := time.Now()
	if err := verifyAuthStream(ctx, ac); err == nil {
		return max(time.Millisecond, time.Since(started)), nil
	}
	c.ResetCarriers()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	ac, err = c.ensureClient()
	if err != nil {
		return 0, err
	}
	started = time.Now()
	if err := verifyAuthStream(ctx, ac); err != nil {
		c.ResetCarriers()
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

// OpenTCP 通过 AnyTLS 连接池打开到 target 的多路复用 TCP 流。
func (c *Client) OpenTCP(ctx context.Context, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("anytls: invalid target")
	}
	dest := M.ParseSocksaddr(target)
	ac, err := c.ensureClient()
	if err != nil {
		return nil, err
	}
	conn, err := ac.CreateProxy(ctx, dest)
	if err != nil {
		return nil, err
	}
	return &eofConn{Conn: conn}, nil
}

// eofConn 将 sing-anytls 收到远端 cmdFIN 后返回的 net.ErrClosed 转为标准 io.EOF，
// 仅在远端关闭且本端未主动调用 Close 时转换，避免破坏标准 net/http 与 io.ReadAll 语义。
type eofConn struct {
	net.Conn
	localClosed atomic.Bool
}

func (c *eofConn) Close() error {
	c.localClosed.Store(true)
	return c.Conn.Close()
}

func (c *eofConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n == 0 && errors.Is(err, net.ErrClosed) && !c.localClosed.Load() {
		return 0, io.EOF
	}
	return n, err
}

// ResetCarriers 关闭当前 AnyTLS 会话池以便物理网络切换后重新拨号。
func (c *Client) ResetCarriers() {
	c.mu.Lock()
	ac := c.ac
	c.ac = nil
	c.mu.Unlock()
	if ac != nil {
		_ = ac.Close()
	}
}

// Close 永久关闭 AnyTLS 客户端。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	ac := c.ac
	c.ac = nil
	c.mu.Unlock()
	if ac != nil {
		return ac.Close()
	}
	return nil
}
