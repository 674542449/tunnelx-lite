package proxyclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// AuthError 标识上游 SOCKS5 或 HTTP 代理鉴权失败。
type AuthError struct {
	Protocol string
	Msg      string
}

func (e *AuthError) Error() string { return e.Protocol + ": " + e.Msg }

// SOCKS5Config 配置 SOCKS5 出站代理客户端。
type SOCKS5Config struct {
	ServerAddr     string
	Username       string
	Password       string
	ConnectTimeout time.Duration
	LocalAddr      net.Addr
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SOCKS5Client 实现标准 RFC 1928 / RFC 1929 SOCKS5 出站代理拨号与探活。
type SOCKS5Client struct {
	cfg   SOCKS5Config
	dials atomic.Int64
}

// NewSOCKS5 校验配置并创建 SOCKS5 出站代理客户端。
func NewSOCKS5(cfg SOCKS5Config) (*SOCKS5Client, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.ServerAddr))
	if err != nil || host == "" {
		return nil, errors.New("socks5: invalid server address")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("socks5: invalid server port")
	}
	if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
		return nil, errors.New("socks5: username/password exceeds 255 bytes")
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 12 * time.Second
	}
	cfg.ServerAddr = net.JoinHostPort(host, portStr)
	return &SOCKS5Client{cfg: cfg}, nil
}

func (c *SOCKS5Client) DialCount() int64 { return c.dials.Load() }

func (c *SOCKS5Client) dialRaw(ctx context.Context) (net.Conn, error) {
	var conn net.Conn
	var err error
	if c.cfg.DialContext != nil {
		conn, err = c.cfg.DialContext(ctx, "tcp", c.cfg.ServerAddr)
	} else {
		nd := &net.Dialer{
			LocalAddr: c.cfg.LocalAddr,
			KeepAlive: 30 * time.Second,
			Control:   c.cfg.Control,
		}
		conn, err = nd.DialContext(ctx, "tcp", c.cfg.ServerAddr)
	}
	if err != nil {
		return nil, err
	}
	c.dials.Add(1)
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	return conn, nil
}

func (c *SOCKS5Client) authenticate(conn net.Conn) error {
	hasCred := c.cfg.Username != "" || c.cfg.Password != ""
	var hello []byte
	if hasCred {
		hello = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		hello = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(hello); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: unexpected protocol version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if !hasCred {
			return &AuthError{Protocol: "socks5", Msg: "server requires username/password authentication"}
		}
		buf := make([]byte, 0, 3+len(c.cfg.Username)+len(c.cfg.Password))
		buf = append(buf, 0x01, byte(len(c.cfg.Username)))
		buf = append(buf, c.cfg.Username...)
		buf = append(buf, byte(len(c.cfg.Password)))
		buf = append(buf, c.cfg.Password...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return &AuthError{Protocol: "socks5", Msg: "username or password rejected"}
		}
		return nil
	case 0xff:
		return &AuthError{Protocol: "socks5", Msg: "no acceptable authentication method"}
	default:
		return fmt.Errorf("socks5: unsupported auth method 0x%02x", resp[1])
	}
}

func (c *SOCKS5Client) withDeadline(ctx context.Context) (context.Context, context.CancelFunc, time.Time) {
	if dl, ok := ctx.Deadline(); ok {
		return ctx, func() {}, dl
	}
	dctx, cancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
	dl, _ := dctx.Deadline()
	return dctx, cancel, dl
}

// Probe 执行一次 SOCKS5 TCP 握手与认证探活，测量真实往返延迟。
func (c *SOCKS5Client) Probe(ctx context.Context) (time.Duration, error) {
	pctx, cancel, dl := c.withDeadline(ctx)
	defer cancel()

	started := time.Now()
	conn, err := c.dialRaw(pctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(dl)
	stopCancel := context.AfterFunc(pctx, func() { _ = conn.Close() })
	defer stopCancel()

	if err := c.authenticate(conn); err != nil {
		if pctx.Err() != nil {
			return 0, pctx.Err()
		}
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

// OpenTCP 通过 SOCKS5 CONNECT 命令建立到 target 的转发流。
func (c *SOCKS5Client) OpenTCP(ctx context.Context, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, errors.New("socks5: invalid target")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("socks5: invalid target port")
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")

	dctx, cancel, dl := c.withDeadline(ctx)
	defer cancel()

	conn, err := c.dialRaw(dctx)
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

	if err := c.authenticate(conn); err != nil {
		return fail(err)
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(errors.New("socks5: target domain too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5: unexpected reply version %d", hdr[0]))
	}
	var discardLen int
	switch hdr[3] {
	case 0x01:
		discardLen = 4 + 2
	case 0x04:
		discardLen = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return fail(err)
		}
		discardLen = int(dlen[0]) + 2
	default:
		return fail(fmt.Errorf("socks5: unsupported reply atyp 0x%02x", hdr[3]))
	}
	if discardLen > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(discardLen)); err != nil {
			return fail(err)
		}
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5: connect failed (%s)", socks5ReplyText(hdr[1])))
	}

	stopCancel()
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5ReplyText(rep byte) string {
	switch rep {
	case 0x01:
		return "general server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("reply 0x%02x", rep)
	}
}
