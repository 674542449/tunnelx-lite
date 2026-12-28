package vless

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/xtls/utls"
)

// RealityAuthError 标识 REALITY 服务端密码学认证未通过（例如回落至伪装网站或密钥/ShortID/SNI 不匹配）。
type RealityAuthError struct {
	Msg string
}

func (e *RealityAuthError) Error() string { return e.Msg }

// RealityDialConfig 配置可复用的标准 REALITY TLS 1.3 握手参数（供 VLESS 与 TXWarp over REALITY 共用）。
type RealityDialConfig struct {
	ServerIP       string
	TargetHost     string
	Port           int
	PublicKey      string
	ShortID        string
	ServerName     string
	Fingerprint    string
	ConnectTimeout time.Duration
	LocalAddr      net.Addr
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	TuneConn       func(net.Conn)
}

// ClientConfig 配置标准 VLESS + REALITY + xtls-rprx-vision 客户端（支持 TCP 与 UDP 转发）。
type ClientConfig struct {
	ServerIP       string
	TargetHost     string
	Port           int
	UUID           string
	PublicKey      string
	ShortID        string
	ServerName     string
	Fingerprint    string
	Flow           string
	ConnectTimeout time.Duration
	LocalAddr      net.Addr
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	TuneConn       func(net.Conn)
}

// Client 实现标准 VLESS + REALITY + Vision 客户端传输复用与拨号。
type Client struct {
	cfg       ClientConfig
	uuid      [16]byte
	serverPub *ecdh.PublicKey
	shortID   [8]byte
	helloID   utls.ClientHelloID
	dials     atomic.Int64
}

func selectClientHelloID(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome", "android":
		return utls.HelloChrome_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "random", "randomized":
		choices := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloFirefox_Auto,
			utls.HelloSafari_Auto,
			utls.HelloIOS_Auto,
			utls.HelloEdge_Auto,
		}
		return choices[rand.IntN(len(choices))]
	default:
		return utls.HelloChrome_Auto
	}
}

// NewClient 校验并构造标准 VLESS + REALITY 客户端。
func NewClient(cfg ClientConfig) (*Client, error) {
	hasHost := strings.TrimSpace(cfg.ServerIP) != "" || (cfg.DialContext != nil && strings.TrimSpace(cfg.TargetHost) != "")
	if !hasHost {
		return nil, errors.New("vless: server IP is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("vless: invalid server port")
	}
	uid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	pubRaw, err := decodeB64Flexible(cfg.PublicKey)
	if err != nil || len(pubRaw) != 32 {
		return nil, errors.New("vless: invalid REALITY public key")
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid REALITY X25519 public key: %w", err)
	}
	sid, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	sni, err := NormalizeSNI(cfg.ServerName)
	if err != nil {
		return nil, err
	}
	cfg.ServerName = sni
	flow := strings.TrimSpace(cfg.Flow)
	if flow != "" && flow != FlowVision && flow != FlowVisionUDP443 {
		return nil, fmt.Errorf("vless: unsupported flow %q", flow)
	}
	cfg.Flow = flow
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 12 * time.Second
	}
	return &Client{
		cfg:       cfg,
		uuid:      uid,
		serverPub: serverPub,
		shortID:   sid,
		helloID:   selectClientHelloID(cfg.Fingerprint),
	}, nil
}

// DialCount 返回当前客户端成功完成 REALITY 握手的累计次数。
func (c *Client) DialCount() int64 { return c.dials.Load() }

// DialRealityConn 校验配置并建立一条完成标准 REALITY 认证握手的 *utls.UConn。
func DialRealityConn(ctx context.Context, cfg RealityDialConfig) (*utls.UConn, error) {
	hasHost := strings.TrimSpace(cfg.ServerIP) != "" || (cfg.DialContext != nil && strings.TrimSpace(cfg.TargetHost) != "")
	if !hasHost {
		return nil, errors.New("vless: server IP is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("vless: invalid server port")
	}
	pubRaw, err := decodeB64Flexible(cfg.PublicKey)
	if err != nil || len(pubRaw) != 32 {
		return nil, errors.New("vless: invalid REALITY public key")
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid REALITY X25519 public key: %w", err)
	}
	sid, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	sni, err := NormalizeSNI(cfg.ServerName)
	if err != nil {
		return nil, err
	}
	cfg.ServerName = sni
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 12 * time.Second
	}
	return dialRealityParsed(ctx, cfg, serverPub, sid, selectClientHelloID(cfg.Fingerprint))
}

// DialReality 建立一条完成标准 REALITY 认证与握手后返回的 *utls.UConn 连接。
func (c *Client) DialReality(ctx context.Context) (*utls.UConn, error) {
	uConn, err := dialRealityParsed(ctx, RealityDialConfig{
		ServerIP:       c.cfg.ServerIP,
		TargetHost:     c.cfg.TargetHost,
		Port:           c.cfg.Port,
		ServerName:     c.cfg.ServerName,
		ConnectTimeout: c.cfg.ConnectTimeout,
		LocalAddr:      c.cfg.LocalAddr,
		Control:        c.cfg.Control,
		DialContext:    c.cfg.DialContext,
		TuneConn:       c.cfg.TuneConn,
	}, c.serverPub, c.shortID, c.helloID)
	if err != nil {
		return nil, err
	}
	c.dials.Add(1)
	return uConn, nil
}

func dialRealityParsed(ctx context.Context, cfg RealityDialConfig, serverPub *ecdh.PublicKey, shortID [8]byte, helloID utls.ClientHelloID) (*utls.UConn, error) {
	dialCtx := ctx
	if _, hasDeadline := dialCtx.Deadline(); !hasDeadline {
		timeout := cfg.ConnectTimeout
		if timeout <= 0 {
			timeout = 12 * time.Second
		}
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(dialCtx, timeout)
		defer cancel()
	}

	host := strings.TrimSpace(cfg.ServerIP)
	if host == "" {
		host = strings.TrimSpace(cfg.TargetHost)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	var raw net.Conn
	var err error
	if cfg.DialContext != nil {
		raw, err = cfg.DialContext(dialCtx, "tcp", addr)
	} else {
		nd := &net.Dialer{
			LocalAddr: cfg.LocalAddr,
			KeepAlive: 30 * time.Second,
			Control:   cfg.Control,
		}
		raw, err = nd.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	if cfg.TuneConn != nil {
		cfg.TuneConn(raw)
	}

	var authKey []byte
	uConn := utls.UClient(raw, &utls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return &RealityAuthError{Msg: "vless reality: empty server certificate"}
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return &RealityAuthError{Msg: fmt.Sprintf("vless reality: parse certificate failed: %v", err)}
			}
			edPub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return &RealityAuthError{Msg: "vless reality: peer returned non-REALITY certificate"}
			}
			if len(authKey) == 0 {
				return &RealityAuthError{Msg: "vless reality: missing auth key"}
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(edPub)
			if !hmac.Equal(mac.Sum(nil), cert.Signature) {
				return &RealityAuthError{Msg: "vless reality: server HMAC signature mismatch"}
			}
			return nil
		},
	}, helloID)

	if err := uConn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("vless reality: build ClientHello failed: %w", err)
	}
	hello := uConn.HandshakeState.Hello
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		_ = raw.Close()
		return nil, errors.New("vless reality: unexpected ClientHello SessionID layout")
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:71], hello.SessionId)

	ks := uConn.HandshakeState.State13.KeyShareKeys
	var privKey *ecdh.PrivateKey
	if ks != nil && ks.Ecdhe != nil && ks.Ecdhe.Curve() == ecdh.X25519() {
		privKey = ks.Ecdhe
	} else if ks != nil && ks.MlkemEcdhe != nil && ks.MlkemEcdhe.Curve() == ecdh.X25519() {
		privKey = ks.MlkemEcdhe
	}
	if privKey == nil {
		_ = raw.Close()
		return nil, errors.New("vless reality: ClientHello missing X25519 KeyShare")
	}
	shared, err := privKey.ECDH(serverPub)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("vless reality: ECDH failed: %w", err)
	}
	authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("vless reality: HKDF failed: %w", err)
	}

	plain := make([]byte, 16)
	plain[0], plain[1], plain[2] = 1, 8, 24
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])

	block, err := aes.NewCipher(authKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:32], plain, hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uConn.HandshakeContext(dialCtx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uConn, nil
}

// Probe 执行一次 1-RTT REALITY 握手与 VLESS UUID 鉴权校验并测量往返延迟。
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	probeTarget := func(host string, port uint16, httpReq string) (time.Duration, error) {
		reqHdr, err := EncodeRequestHeader(Request{
			UUID:    c.uuid,
			Flow:    "",
			Command: CommandTCP,
			Host:    host,
			Port:    port,
		})
		if err != nil {
			return 0, err
		}
		started := time.Now()
		uc, err := c.DialReality(ctx)
		if err != nil {
			return 0, err
		}
		stopClose := context.AfterFunc(ctx, func() { _ = uc.Close() })
		defer func() {
			stopClose()
			_ = uc.Close()
		}()
		_ = uc.SetDeadline(time.Now().Add(6 * time.Second))
		payload := reqHdr
		if httpReq != "" {
			payload = append(append([]byte(nil), reqHdr...), httpReq...)
		}
		if _, err := uc.Write(payload); err != nil {
			return 0, err
		}
		if rerr := ReadResponse(uc); rerr != nil {
			return 0, rerr
		}
		return max(time.Millisecond, time.Since(started)), nil
	}

	rtt, err := probeTarget("127.0.0.1", 9, "")
	if err == nil {
		return rtt, nil
	}
	var ra *RealityAuthError
	if errors.As(err, &ra) {
		return 0, err
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	// 第三方标准 Xray 服务端可能直接拒绝 127.0.0.1:9 而不返回 VLESS 响应头；回退一次最小公网头探测以区分 UUID 有效与错误
	if rtt2, err2 := probeTarget("1.1.1.1", 80, "HEAD /generate_204 HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); err2 == nil {
		return rtt2, nil
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return 0, errors.New("vless: UUID authentication failed or connection rejected")
}

// OpenTCP 通过 VLESS + REALITY 打开到 target 的 TCP 隧道，并按 Flow 配置启用 Vision 零拷贝流控。
func (c *Client) OpenTCP(ctx context.Context, target string) (net.Conn, bool, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, false, errors.New("vless: invalid target")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, false, errors.New("vless: invalid target port")
	}
	reqHdr, err := EncodeRequestHeader(Request{
		UUID:    c.uuid,
		Flow:    c.cfg.Flow,
		Command: CommandTCP,
		Host:    host,
		Port:    uint16(portNum),
	})
	if err != nil {
		return nil, false, err
	}

	uConn, err := c.DialReality(ctx)
	if err != nil {
		return nil, false, err
	}
	sc := newClientStreamConn(uConn, reqHdr)
	if c.cfg.Flow == FlowVision || c.cfg.Flow == FlowVisionUDP443 {
		vc, err := NewVisionConn(sc, uConn, c.uuid)
		if err != nil {
			_ = sc.Close()
			return nil, false, err
		}
		return vc, true, nil
	}
	return sc, false, nil
}

type udpRecvItem struct {
	data []byte
	err  error
}

// UDPStream 实现基于 VLESS v0 CommandUDP (0x02) 的长度前缀 UDP 数据报通道。
type UDPStream struct {
	sc        *clientStreamConn
	writeMu   sync.Mutex
	recvCh    chan udpRecvItem
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

// OpenUDP 通过 VLESS + REALITY (CommandUDP = 0x02, Flow = "") 打开到 target 的 UDP 转发通道。
func (c *Client) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errors.New("vless: invalid udp target")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, errors.New("vless: invalid udp target port")
	}
	reqHdr, err := EncodeRequestHeader(Request{
		UUID:    c.uuid,
		Flow:    "",
		Command: CommandUDP,
		Host:    host,
		Port:    uint16(portNum),
	})
	if err != nil {
		return nil, err
	}
	uConn, err := c.DialReality(ctx)
	if err != nil {
		return nil, err
	}
	sc := newClientStreamConn(uConn, reqHdr)
	u := &UDPStream{
		sc:     sc,
		recvCh: make(chan udpRecvItem, 64),
		done:   make(chan struct{}),
	}
	go u.recvLoop()
	return u, nil
}

func (u *UDPStream) recvLoop() {
	defer func() {
		u.closed.Store(true)
		u.closeDone()
	}()
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(u.sc, lenBuf[:]); err != nil {
			select {
			case u.recvCh <- udpRecvItem{err: err}:
			case <-u.done:
			}
			return
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen == 0 {
			continue
		}
		pkt := make([]byte, plen)
		if _, err := io.ReadFull(u.sc, pkt); err != nil {
			select {
			case u.recvCh <- udpRecvItem{err: err}:
			case <-u.done:
			}
			return
		}
		select {
		case u.recvCh <- udpRecvItem{data: pkt}:
		case <-u.done:
			return
		default:
			// 队列满时丢弃最旧或当前包，保持非阻塞读取
		}
	}
}

func (u *UDPStream) closeDone() {
	u.closeOnce.Do(func() {
		close(u.done)
	})
}

func (u *UDPStream) Send(b []byte) error {
	if len(b) > 65535 {
		return errors.New("vless: udp datagram too large")
	}
	if u.closed.Load() {
		return net.ErrClosed
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(b)))
	copy(frame[2:], b)
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.closed.Load() {
		return net.ErrClosed
	}
	_ = u.sc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := u.sc.Write(frame)
	_ = u.sc.SetWriteDeadline(time.Time{})
	return err
}

func (u *UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case item := <-u.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	default:
	}
	select {
	case item := <-u.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-u.done:
		select {
		case item := <-u.recvCh:
			if item.err != nil {
				return nil, item.err
			}
			return item.data, nil
		default:
			return nil, io.EOF
		}
	}
}

func (u *UDPStream) Close() error {
	u.closed.Store(true)
	u.closeDone()
	return u.sc.Close()
}

// clientStreamConn 封装已握手的 *utls.UConn：
// 首次写入时将 VLESS v0 请求头与首块业务数据（例如 Vision 首块）合包发送，
// 15ms 内若应用尚未写入（如服务端先发数据的协议）则自动冲刷请求头，首次读取前先消耗 2 字节 VLESS 响应头。
type clientStreamConn struct {
	uConn      *utls.UConn
	reqHeader  []byte
	writeMu    sync.Mutex
	headerSent bool
	closed     bool
	timer      *time.Timer
	readOnce   sync.Once
	readHdrErr error
}

func newClientStreamConn(uConn *utls.UConn, reqHeader []byte) *clientStreamConn {
	sc := &clientStreamConn{
		uConn:     uConn,
		reqHeader: reqHeader,
	}
	sc.timer = time.AfterFunc(15*time.Millisecond, func() {
		_ = sc.FlushHeader()
	})
	return sc
}

func (c *clientStreamConn) StopTimer() {
	c.writeMu.Lock()
	t := c.timer
	c.timer = nil
	c.writeMu.Unlock()
	if t != nil {
		t.Stop()
	}
}

func (c *clientStreamConn) FlushHeader() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed || c.headerSent {
		return nil
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.headerSent = true
	hdr := c.reqHeader
	c.reqHeader = nil
	_, err := c.uConn.Write(hdr)
	return err
}

func (c *clientStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if !c.headerSent {
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
		c.headerSent = true
		hdr := c.reqHeader
		c.reqHeader = nil
		if len(p) == 0 {
			_, err := c.uConn.Write(hdr)
			return 0, err
		}
		buf := make([]byte, len(hdr)+len(p))
		copy(buf, hdr)
		copy(buf[len(hdr):], p)
		if _, err := c.uConn.Write(buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.uConn.Write(p)
}

func (c *clientStreamConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() {
		c.readHdrErr = ReadResponse(c.uConn)
	})
	if c.readHdrErr != nil {
		return 0, c.readHdrErr
	}
	return c.uConn.Read(p)
}

func (c *clientStreamConn) CloseWrite() error {
	_ = c.FlushHeader()
	return c.uConn.CloseWrite()
}

func (c *clientStreamConn) Close() error {
	c.writeMu.Lock()
	c.closed = true
	t := c.timer
	c.timer = nil
	c.writeMu.Unlock()
	if t != nil {
		t.Stop()
	}
	return c.uConn.Close()
}

func (c *clientStreamConn) LocalAddr() net.Addr                { return c.uConn.LocalAddr() }
func (c *clientStreamConn) RemoteAddr() net.Addr               { return c.uConn.RemoteAddr() }
func (c *clientStreamConn) SetDeadline(t time.Time) error      { return c.uConn.SetDeadline(t) }
func (c *clientStreamConn) SetReadDeadline(t time.Time) error  { return c.uConn.SetReadDeadline(t) }
func (c *clientStreamConn) SetWriteDeadline(t time.Time) error { return c.uConn.SetWriteDeadline(t) }
