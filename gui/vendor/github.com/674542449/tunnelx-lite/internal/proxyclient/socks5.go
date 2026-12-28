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
	"sync"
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

type socks5UDPRecvItem struct {
	data []byte
	err  error
}

// SOCKS5UDPStream 实现基于 RFC 1928 UDP ASSOCIATE 的出站 SOCKS5 UDP 转发通道。
type SOCKS5UDPStream struct {
	ctrl      net.Conn
	udp       net.Conn
	hdr       []byte // [0x00, 0x00, 0x00, ATYP, ADDR, PORT]
	writeMu   sync.Mutex
	recvCh    chan socks5UDPRecvItem
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func encodeSOCKS5Address(host string, port int) ([]byte, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || port < 1 || port > 65535 {
		return nil, errors.New("socks5: invalid udp target")
	}
	out := make([]byte, 0, 7+len(host))
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 0x01)
			out = append(out, ip4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("socks5: target domain too long")
		}
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return out, nil
}

func readSOCKS5ReplyAddress(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return "", 0, err
		}
		d := make([]byte, dlen[0])
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	default:
		return "", 0, fmt.Errorf("socks5: unsupported reply atyp 0x%02x", atyp)
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

// OpenUDP 通过 RFC 1928 SOCKS5 UDP ASSOCIATE 建立到 target 的 UDP 转发通道（不支持经 TCP 链式代理中转）。
func (c *SOCKS5Client) OpenUDP(ctx context.Context, target string) (*SOCKS5UDPStream, error) {
	if c.cfg.DialContext != nil {
		return nil, errors.New("socks5: UDP ASSOCIATE is unavailable over chained TCP dialer")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, errors.New("socks5: invalid udp target")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("socks5: invalid udp target port")
	}
	encAddr, err := encodeSOCKS5Address(host, port)
	if err != nil {
		return nil, err
	}

	dctx, cancel, dl := c.withDeadline(ctx)
	defer cancel()

	ctrl, err := c.dialRaw(dctx)
	if err != nil {
		return nil, err
	}
	_ = ctrl.SetDeadline(dl)
	stopCancel := context.AfterFunc(dctx, func() { _ = ctrl.Close() })

	fail := func(ferr error) (*SOCKS5UDPStream, error) {
		stopCancel()
		_ = ctrl.Close()
		if dctx.Err() != nil && ferr != nil {
			var authErr *AuthError
			if !errors.As(ferr, &authErr) {
				return nil, dctx.Err()
			}
		}
		return nil, ferr
	}

	if err := c.authenticate(ctrl); err != nil {
		return fail(err)
	}
	// 发送 UDP ASSOCIATE (cmd=0x03, addr=0.0.0.0:0)
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(ctrl, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5: unexpected reply version %d", hdr[0]))
	}
	bndHost, bndPort, err := readSOCKS5ReplyAddress(ctrl, hdr[3])
	if err != nil {
		return fail(err)
	}
	if hdr[1] != 0x00 {
		return fail(fmt.Errorf("socks5: udp associate failed (%s)", socks5ReplyText(hdr[1])))
	}
	if bndPort == 0 {
		return fail(errors.New("socks5: server returned zero UDP relay port"))
	}

	relayHost := strings.TrimSpace(bndHost)
	if relayHost == "" {
		if ta, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
			relayHost = ta.IP.String()
		} else if sh, _, serr := net.SplitHostPort(c.cfg.ServerAddr); serr == nil {
			relayHost = sh
		}
	} else if ip := net.ParseIP(relayHost); ip != nil && ip.IsUnspecified() {
		if ta, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
			relayHost = ta.IP.String()
		} else if sh, _, serr := net.SplitHostPort(c.cfg.ServerAddr); serr == nil {
			relayHost = sh
		}
	}
	udpNet := "udp"
	if ip := net.ParseIP(relayHost); ip != nil {
		if ip.To4() != nil {
			udpNet = "udp4"
		} else {
			udpNet = "udp6"
		}
	}
	nd := &net.Dialer{
		Timeout: c.cfg.ConnectTimeout,
		Control: c.cfg.Control,
	}
	udpConn, err := nd.DialContext(dctx, udpNet, net.JoinHostPort(relayHost, strconv.Itoa(int(bndPort))))
	if err != nil {
		return fail(err)
	}

	stopCancel()
	_ = ctrl.SetDeadline(time.Time{})

	pktHdr := make([]byte, 3+len(encAddr))
	copy(pktHdr[3:], encAddr)
	s := &SOCKS5UDPStream{
		ctrl:   ctrl,
		udp:    udpConn,
		hdr:    pktHdr,
		recvCh: make(chan socks5UDPRecvItem, 64),
		done:   make(chan struct{}),
	}
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		_ = s.Close()
	}()
	go s.recvLoop()
	return s, nil
}

func (s *SOCKS5UDPStream) recvLoop() {
	defer func() {
		s.closed.Store(true)
		s.closeDone()
	}()
	buf := make([]byte, 65535)
	for {
		n, err := s.udp.Read(buf)
		if err != nil {
			select {
			case s.recvCh <- socks5UDPRecvItem{err: err}:
			case <-s.done:
			}
			return
		}
		if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		var off int
		switch buf[3] {
		case 0x01:
			off = 4 + 4 + 2
		case 0x04:
			off = 4 + 16 + 2
		case 0x03:
			if n < 5 {
				continue
			}
			off = 5 + int(buf[4]) + 2
		default:
			continue
		}
		if n < off {
			continue
		}
		cp := append([]byte(nil), buf[off:n]...)
		select {
		case s.recvCh <- socks5UDPRecvItem{data: cp}:
		case <-s.done:
			return
		default:
		}
	}
}

func (s *SOCKS5UDPStream) closeDone() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

func (s *SOCKS5UDPStream) Send(b []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	if len(s.hdr)+len(b) > 65535 {
		return errors.New("socks5: udp datagram too large")
	}
	pkt := make([]byte, len(s.hdr)+len(b))
	copy(pkt, s.hdr)
	copy(pkt[len(s.hdr):], b)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	_ = s.udp.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := s.udp.Write(pkt)
	return err
}

func (s *SOCKS5UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case item := <-s.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	default:
	}
	select {
	case item := <-s.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		select {
		case item := <-s.recvCh:
			if item.err != nil {
				return nil, item.err
			}
			return item.data, nil
		default:
			return nil, io.EOF
		}
	}
}

func (s *SOCKS5UDPStream) Close() error {
	s.closed.Store(true)
	s.closeDone()
	_ = s.udp.Close()
	return s.ctrl.Close()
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
