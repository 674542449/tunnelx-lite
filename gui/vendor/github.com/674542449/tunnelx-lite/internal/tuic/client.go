package tuic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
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
	"github.com/apernet/quic-go"
)

// ClientConfig 配置 TUIC v5 客户端。
type ClientConfig struct {
	ServerIP     string
	Port         int
	UUID         string
	Password     string
	ServerName   string
	PinSHA256    string
	Insecure     bool
	ALPN         string
	UDPRelayMode string // "native" (默认) 或 "quic"
	Control      func(network, address string, c syscall.RawConn) error
}

// Client 管理长生命周期的 TUIC v5 QUIC 会话并提供多路 TCP 与双模式原生 UDP 转发。
type Client struct {
	cfg     ClientConfig
	uuid    [16]byte
	pinHex  string
	mu      sync.Mutex
	sess    *clientSession
	epoch   uint64
	closed  bool
	dials   atomic.Int64
}

type clientSession struct {
	client      *Client
	pc          net.PacketConn
	tr          *quic.Transport
	qc          *quic.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	reassembler *fragReassembler
	udpMu       sync.Mutex
	udpMap      map[uint16]*UDPStream
	nextAssocID atomic.Uint32
	nextPktID   atomic.Uint32
	closeOnce   sync.Once
}

// NewClient 校验配置并创建 TUIC v5 客户端实例。
func NewClient(cfg ClientConfig) (*Client, error) {
	ip := net.ParseIP(strings.TrimSpace(cfg.ServerIP))
	if ip == nil {
		return nil, errors.New("tuic: invalid literal server_ip")
	}
	if cfg.Port < 1 || cfg.Port > 65535 || cfg.Password == "" {
		return nil, errors.New("tuic: invalid endpoint or password")
	}
	uuid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.UDPRelayMode))
	if mode == "" {
		mode = "native"
	}
	if mode != "native" && mode != "quic" {
		return nil, errors.New("tuic: udp_relay_mode must be native or quic")
	}
	cfg.UDPRelayMode = mode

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
		uuid:   uuid,
		pinHex: pinHex,
	}, nil
}

func (c *Client) DialCount() int64 { return c.dials.Load() }

func (c *Client) dialSession(ctx context.Context) (*clientSession, error) {
	ip := net.ParseIP(strings.TrimSpace(c.cfg.ServerIP))
	if ip == nil {
		return nil, errors.New("tuic: invalid server IP")
	}
	udpNet := "udp4"
	if ip.To4() == nil {
		udpNet = "udp6"
	}
	remoteAddr := net.JoinHostPort(ip.String(), strconv.Itoa(c.cfg.Port))
	var ctrl func(network, address string, c syscall.RawConn) error
	if c.cfg.Control != nil {
		ctrl = func(network, _ string, rc syscall.RawConn) error {
			return c.cfg.Control(network, remoteAddr, rc)
		}
	}
	lc := net.ListenConfig{Control: ctrl}
	pc, err := lc.ListenPacket(ctx, udpNet, "")
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 << 20)
		_ = uc.SetWriteBuffer(4 << 20)
	}
	var srk quic.StatelessResetKey
	_, _ = rand.Read(srk[:])
	tr := &quic.Transport{
		Conn:              pc,
		StatelessResetKey: &srk,
	}

	sni := strings.TrimSpace(c.cfg.ServerName)
	if sni == "" {
		sni = ip.String()
	}
	var nextProtos []string
	for _, part := range strings.Split(c.cfg.ALPN, ",") {
		if p := strings.TrimSpace(part); p != "" {
			nextProtos = append(nextProtos, p)
		}
	}
	if len(nextProtos) == 0 {
		nextProtos = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		ServerName: sni,
		NextProtos: nextProtos,
		MinVersion: tls.VersionTLS13,
	}
	if c.pinHex != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = config.VerifyTLSCertPin(c.pinHex)
	} else if c.cfg.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}

	quicCfg := &quic.Config{
		MaxIdleTimeout:                 45 * time.Second,
		HandshakeIdleTimeout:           10 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          1024,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 20 << 20,
		MaxConnectionReceiveWindow:     20 << 20,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           1400,
	}
	qc, err := tr.Dial(ctx, &net.UDPAddr{IP: ip, Port: c.cfg.Port}, tlsCfg, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}

	token, err := ExportAuthToken(qc.ConnectionState().TLS, c.uuid, c.cfg.Password)
	if err != nil || len(token) != 32 {
		_ = qc.CloseWithError(tuicAuthErrCode, "ekm failed")
		_ = tr.Close()
		_ = pc.Close()
		return nil, errors.New("tuic: failed to export TLS authentication token")
	}

	uni, err := qc.OpenUniStreamSync(ctx)
	if err != nil {
		_ = qc.CloseWithError(0, "")
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	var authFrame [50]byte
	authFrame[0] = Version
	authFrame[1] = CmdAuthenticate
	copy(authFrame[2:18], c.uuid[:])
	copy(authFrame[18:50], token)
	if _, err := uni.Write(authFrame[:]); err != nil {
		_ = uni.Close()
		_ = qc.CloseWithError(0, "")
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	_ = uni.Close()

	sctx, scancel := context.WithCancel(context.Background())
	sess := &clientSession{
		client:      c,
		pc:          pc,
		tr:          tr,
		qc:          qc,
		ctx:         sctx,
		cancel:      scancel,
		reassembler: newFragReassembler(),
		udpMap:      make(map[uint16]*UDPStream),
	}
	go sess.recvUniLoop()
	go sess.recvDatagramLoop()
	go sess.heartbeatLoop()
	return sess, nil
}

func (c *Client) ensureSession(ctx context.Context) (*clientSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.sess != nil && c.sess.ctx.Err() == nil && c.sess.qc.Context().Err() == nil {
		s := c.sess
		c.mu.Unlock()
		return s, nil
	}
	epoch := c.epoch
	c.mu.Unlock()

	sess, err := c.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.closed || c.epoch != epoch {
		c.mu.Unlock()
		sess.close()
		if c.closed {
			return nil, net.ErrClosed
		}
		return nil, context.Canceled
	}
	if c.sess != nil && c.sess.ctx.Err() == nil && c.sess.qc.Context().Err() == nil {
		existing := c.sess
		c.mu.Unlock()
		sess.close()
		return existing, nil
	}
	if c.sess != nil {
		c.sess.close()
	}
	c.sess = sess
	c.dials.Add(1)
	c.mu.Unlock()
	return sess, nil
}

func (c *Client) invalidate(old *clientSession) {
	c.mu.Lock()
	if c.sess == old {
		c.sess = nil
	}
	c.mu.Unlock()
	if old != nil {
		old.close()
	}
}

func (sess *clientSession) close() {
	sess.closeOnce.Do(func() {
		sess.cancel()
		sess.udpMu.Lock()
		list := make([]*UDPStream, 0, len(sess.udpMap))
		for _, u := range sess.udpMap {
			list = append(list, u)
		}
		clear(sess.udpMap)
		sess.udpMu.Unlock()
		for _, u := range list {
			u.closeLocal()
		}
		_ = sess.qc.CloseWithError(0, "")
		_ = sess.tr.Close()
		_ = sess.pc.Close()
	})
}

func (sess *clientSession) heartbeatLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sess.ctx.Done():
			return
		case <-sess.qc.Context().Done():
			sess.close()
			return
		case <-ticker.C:
			if err := sess.qc.SendDatagram([]byte{Version, CmdHeartbeat}); err != nil {
				if us, uerr := sess.qc.OpenUniStream(); uerr == nil {
					_, _ = us.Write([]byte{Version, CmdHeartbeat})
					_ = us.Close()
				}
			}
		}
	}
}

func (sess *clientSession) recvUniLoop() {
	for {
		rs, err := sess.qc.AcceptUniStream(sess.ctx)
		if err != nil {
			return
		}
		go func(stream *quic.ReceiveStream) {
			var hdr [2]byte
			if _, err := io.ReadFull(stream, hdr[:]); err != nil || hdr[0] != Version || hdr[1] != CmdPacket {
				stream.CancelRead(0)
				return
			}
			pkt, err := readUDPPacket(stream)
			if err != nil {
				stream.CancelRead(0)
				return
			}
			sess.dispatchUDPPacket(pkt)
		}(rs)
	}
}

func (sess *clientSession) recvDatagramLoop() {
	for {
		msg, err := sess.qc.ReceiveDatagram(sess.ctx)
		if err != nil {
			return
		}
		if len(msg) < 2 || msg[0] != Version || msg[1] != CmdPacket {
			continue
		}
		pkt, err := readUDPPacket(bytes.NewReader(msg[2:]))
		if err != nil {
			continue
		}
		sess.dispatchUDPPacket(pkt)
	}
}

func (sess *clientSession) dispatchUDPPacket(pkt *udpPacketHeader) {
	_, payload, ok := sess.reassembler.push(pkt)
	if !ok {
		return
	}
	sess.udpMu.Lock()
	u := sess.udpMap[pkt.assocID]
	sess.udpMu.Unlock()
	if u == nil {
		return
	}
	select {
	case u.recvCh <- udpItem{data: payload}:
	default:
	}
}

func (sess *clientSession) verifyLoopbackAuth(ctx context.Context) error {
	st, err := sess.qc.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	req, err := appendAddress([]byte{Version, CmdConnect}, "127.0.0.1:9")
	if err != nil {
		_ = st.Close()
		return err
	}
	if _, err := st.Write(req); err != nil {
		_ = st.Close()
		return err
	}
	var buf [1]byte
	dl := time.Now().Add(6 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = st.SetReadDeadline(dl)
	_, rerr := st.Read(buf[:])
	_ = st.Close()
	if rerr == nil || errors.Is(rerr, io.EOF) {
		// 仅关闭单个探活流而不切断整条 QUIC 连接（若 EKM 认证失败，服务端会发 ApplicationError 关闭整条 QUIC 连接）
		if sess.qc.Context().Err() != nil {
			return errors.New("tuic: authentication failed")
		}
		return nil
	}
	var appErr *quic.ApplicationError
	if errors.As(rerr, &appErr) {
		return errors.New("tuic: authentication rejected by server")
	}
	var streamErr *quic.StreamError
	if errors.As(rerr, &streamErr) && sess.qc.Context().Err() == nil {
		return nil
	}
	if sess.qc.Context().Err() != nil {
		return errors.New("tuic: authentication rejected or connection closed")
	}
	return rerr
}

// Probe 执行一次独立的 QUIC + CertPin + TLS EKM 认证探活并测量往返延迟。
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	started := time.Now()
	sess, err := c.dialSession(ctx)
	if err != nil {
		return 0, err
	}
	defer sess.close()
	if err := sess.verifyLoopbackAuth(ctx); err != nil {
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

// CheckHealth 优先复用活跃 QUIC 连接探活（0 新增握手），断线时重建。
func (c *Client) CheckHealth(ctx context.Context) (time.Duration, error) {
	c.mu.Lock()
	sess := c.sess
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if sess != nil && sess.ctx.Err() == nil && sess.qc.Context().Err() == nil {
		started := time.Now()
		if err := sess.verifyLoopbackAuth(ctx); err == nil {
			return max(time.Millisecond, time.Since(started)), nil
		}
		c.invalidate(sess)
	}
	started := time.Now()
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return 0, err
	}
	if err := sess.verifyLoopbackAuth(ctx); err != nil {
		c.invalidate(sess)
		return 0, err
	}
	return max(time.Millisecond, time.Since(started)), nil
}

// OpenTCP 通过当前活跃 TUIC v5 QUIC 会话打开一条目标 TCP 流。
func (c *Client) OpenTCP(ctx context.Context, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("tuic: invalid target")
	}
	req, err := appendAddress([]byte{Version, CmdConnect}, target)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.ensureSession(ctx)
		if err != nil {
			return nil, err
		}
		st, err := sess.qc.OpenStreamSync(ctx)
		if err == nil {
			if _, werr := st.Write(req); werr == nil {
				return &tuicTCPConn{
					Stream: st,
					local:  sess.qc.LocalAddr(),
					remote: sess.qc.RemoteAddr(),
				}, nil
			}
			_ = st.Close()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c.invalidate(sess)
	}
	return nil, net.ErrClosed
}

type tuicTCPConn struct {
	*quic.Stream
	local       net.Addr
	remote      net.Addr
	writeClosed atomic.Bool
}

func (c *tuicTCPConn) LocalAddr() net.Addr  { return c.local }
func (c *tuicTCPConn) RemoteAddr() net.Addr { return c.remote }
func (c *tuicTCPConn) CloseWrite() error {
	c.writeClosed.Store(true)
	return c.Stream.Close()
}
func (c *tuicTCPConn) Close() error {
	c.Stream.CancelRead(0)
	if !c.writeClosed.Load() {
		c.Stream.CancelWrite(0)
	}
	return c.Stream.Close()
}

// UDPStream 实现到指定目标的 TUIC v5 UDP 数据报（Native 或 QUIC 流模式）转发通道。
type UDPStream struct {
	sess    *clientSession
	assocID uint16
	target  string
	recvCh  chan udpItem
	done    chan struct{}
	once    sync.Once
}

type udpItem struct {
	data []byte
	err  error
}

// OpenUDP 打开一条 TUIC v5 UDP 会话通道。
func (c *Client) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, errors.New("tuic: invalid udp target")
	}
	sess, err := c.ensureSession(ctx)
	if err != nil {
		return nil, err
	}
	assocID := uint16(sess.nextAssocID.Add(1))
	u := &UDPStream{
		sess:    sess,
		assocID: assocID,
		target:  target,
		recvCh:  make(chan udpItem, 64),
		done:    make(chan struct{}),
	}
	sess.udpMu.Lock()
	if sess.ctx.Err() != nil {
		sess.udpMu.Unlock()
		return nil, net.ErrClosed
	}
	sess.udpMap[assocID] = u
	sess.udpMu.Unlock()
	return u, nil
}

func (u *UDPStream) Send(payload []byte) error {
	pktID := uint16(u.sess.nextPktID.Add(1))
	if u.sess.client.cfg.UDPRelayMode == "quic" {
		if len(payload) > 65507 {
			return errors.New("tuic: udp datagram too large")
		}
		hdr, err := encodeUDPPacketHeader(u.assocID, pktID, 1, 0, uint16(len(payload)), u.target)
		if err != nil {
			return err
		}
		openCtx, cancel := context.WithTimeout(u.sess.ctx, 2*time.Second)
		us, err := u.sess.qc.OpenUniStreamSync(openCtx)
		cancel()
		if err != nil {
			return err
		}
		if _, err := us.Write(hdr); err != nil {
			_ = us.Close()
			return err
		}
		if len(payload) > 0 {
			if _, err := us.Write(payload); err != nil {
				_ = us.Close()
				return err
			}
		}
		return us.Close()
	}

	return sendDatagramChunks(u.sess.qc, u.assocID, pktID, u.target, payload)
}

func (u *UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case item := <-u.recvCh:
		return item.data, item.err
	case <-u.done:
		return nil, net.ErrClosed
	case <-u.sess.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (u *UDPStream) closeLocal() {
	u.once.Do(func() {
		close(u.done)
	})
}

func (u *UDPStream) Close() error {
	u.sess.udpMu.Lock()
	delete(u.sess.udpMap, u.assocID)
	u.sess.udpMu.Unlock()
	u.closeLocal()
	if us, err := u.sess.qc.OpenUniStream(); err == nil {
		var frame [4]byte
		frame[0] = Version
		frame[1] = CmdDissociate
		binary.BigEndian.PutUint16(frame[2:4], u.assocID)
		_, _ = us.Write(frame[:])
		_ = us.Close()
	}
	return nil
}

// ResetCarriers 关闭现有 QUIC 会话以便在网络切换后立即重建。
func (c *Client) ResetCarriers() {
	c.mu.Lock()
	c.epoch++
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if sess != nil {
		sess.close()
	}
}

// Close 永久关闭 TUIC v5 客户端。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.epoch++
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if sess != nil {
		sess.close()
	}
	return nil
}
