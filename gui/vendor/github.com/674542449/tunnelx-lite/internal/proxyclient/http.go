package proxyclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
)

// HTTPConfig 配置 HTTP / HTTPS (CONNECT) 出站代理客户端。
type HTTPConfig struct {
	ServerAddr     string
	Username       string
	Password       string
	TLS            bool
	ServerName     string
	PinSHA256      string
	Insecure       bool
	ProbeTarget    string
	ConnectTimeout time.Duration
	LocalAddr      net.Addr
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// HTTPClient 实现标准 HTTP / HTTPS CONNECT 隧道出站客户端。
type HTTPClient struct {
	cfg    HTTPConfig
	pinHex string
	auth   string
	dials  atomic.Int64
}

// NewHTTP 校验配置并创建 HTTP(S) CONNECT 代理客户端。
func NewHTTP(cfg HTTPConfig) (*HTTPClient, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.ServerAddr))
	if err != nil || host == "" {
		return nil, errors.New("http proxy: invalid server address")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("http proxy: invalid server port")
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 12 * time.Second
	}
	if strings.TrimSpace(cfg.ProbeTarget) == "" {
		cfg.ProbeTarget = "1.1.1.1:443"
	}
	var pinHex string
	if cfg.TLS && strings.TrimSpace(cfg.PinSHA256) != "" {
		norm, err := config.NormalizePinSHA256(cfg.PinSHA256)
		if err != nil {
			return nil, err
		}
		pinHex = norm
	}
	var authHeader string
	if cfg.Username != "" || cfg.Password != "" {
		rawCred := cfg.Username + ":" + cfg.Password
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(rawCred))
	}
	cfg.ServerAddr = net.JoinHostPort(host, portStr)
	return &HTTPClient{
		cfg:    cfg,
		pinHex: pinHex,
		auth:   authHeader,
	}, nil
}

func (c *HTTPClient) DialCount() int64 { return c.dials.Load() }

func (c *HTTPClient) withDeadline(ctx context.Context) (context.Context, context.CancelFunc, time.Time) {
	if dl, ok := ctx.Deadline(); ok {
		return ctx, func() {}, dl
	}
	dctx, cancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
	dl, _ := dctx.Deadline()
	return dctx, cancel, dl
}

func (c *HTTPClient) dialTransport(ctx context.Context) (net.Conn, error) {
	var raw net.Conn
	var err error
	if c.cfg.DialContext != nil {
		raw, err = c.cfg.DialContext(ctx, "tcp", c.cfg.ServerAddr)
	} else {
		nd := &net.Dialer{
			LocalAddr: c.cfg.LocalAddr,
			KeepAlive: 30 * time.Second,
			Control:   c.cfg.Control,
		}
		raw, err = nd.DialContext(ctx, "tcp", c.cfg.ServerAddr)
	}
	if err != nil {
		return nil, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if !c.cfg.TLS {
		c.dials.Add(1)
		return raw, nil
	}

	sni := strings.TrimSpace(c.cfg.ServerName)
	tlsCfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.pinHex != "" || c.cfg.Insecure,
	}
	if c.pinHex != "" {
		tlsCfg.VerifyPeerCertificate = config.VerifyTLSCertPin(c.pinHex)
	}
	tc := tls.Client(raw, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	c.dials.Add(1)
	return tc, nil
}

// Probe 通过 CONNECT 探测目标验证 HTTP(S) 代理鉴权与连通性并测量延迟。
func (c *HTTPClient) Probe(ctx context.Context) (time.Duration, error) {
	started := time.Now()
	conn, err := c.OpenTCP(ctx, c.cfg.ProbeTarget)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return max(time.Millisecond, time.Since(started)), nil
}

// OpenTCP 通过 HTTP / HTTPS CONNECT 隧道连接至 target。
func (c *HTTPClient) OpenTCP(ctx context.Context, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("http proxy: invalid target")
	}
	dctx, cancel, dl := c.withDeadline(ctx)
	defer cancel()

	conn, err := c.dialTransport(dctx)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(dl)
	stopCancel := context.AfterFunc(dctx, func() { _ = conn.Close() })

	fail := func(ferr error) (net.Conn, error) {
		stopCancel()
		_ = conn.Close()
		if dctx.Err() != nil && ferr != nil {
			var authErr *AuthError
			if !errors.As(ferr, &authErr) {
				return nil, dctx.Err()
			}
		}
		return nil, ferr
	}

	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(target)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(target)
	req.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if c.auth != "" {
		req.WriteString("Proxy-Authorization: ")
		req.WriteString(c.auth)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")

	if _, err := conn.Write([]byte(req.String())); err != nil {
		return fail(err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fail(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return fail(&AuthError{Protocol: "http", Msg: "proxy authentication failed (HTTP 407)"})
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fail(fmt.Errorf("http proxy: CONNECT rejected with HTTP %d", resp.StatusCode))
	}

	stopCancel()
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
