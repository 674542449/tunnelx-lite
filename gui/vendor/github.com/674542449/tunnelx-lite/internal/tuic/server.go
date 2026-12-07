package tuic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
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

// ServerConfig 配置独立端口的 TUIC v5 (QUIC/UDP) 服务端。
type ServerConfig struct {
	Listen        string
	Network       string // "", "udp4", "udp6"
	UUID          string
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

// Server 实现 TUIC v5 服务端（支持 TLS EKM 认证、TCP 中继及 Native/QUIC 双模式 UDP 转发）。
type Server struct {
	cfg         ServerConfig
	uuid        [16]byte
	pc          net.PacketConn
	tr          *quic.Transport
	listener    *quic.Listener
	globalSlots chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	closedMu    sync.Mutex
	closed      bool
}

const (
	tuicAuthErrCode quic.ApplicationErrorCode = 0x01
	tuicBadCmdCode  quic.ApplicationErrorCode = 0x02
)

// NewServer 校验配置并绑定 TUIC v5 QUIC/UDP 监听端口。
func NewServer(cfg ServerConfig) (*Server, error) {
	uuid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if cfg.Password == "" || len(cfg.Certificates) == 0 || cfg.Dialer == nil || cfg.Listen == "" {
		return nil, errors.New("tuic: incomplete server configuration")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 1024
	}

	udpNet := "udp"
	switch cfg.Network {
	case "tcp4", "udp4":
		udpNet = "udp4"
	case "tcp6", "udp6":
		udpNet = "udp6"
	}
	pc, err := net.ListenPacket(udpNet, cfg.Listen)
	if err != nil {
		return nil, err
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(8 << 20)
		_ = uc.SetWriteBuffer(8 << 20)
	}
	var srk quic.StatelessResetKey
	_, _ = rand.Read(srk[:])
	tr := &quic.Transport{
		Conn:              pc,
		StatelessResetKey: &srk,
	}
	tlsCfg := &tls.Config{
		Certificates: cfg.Certificates,
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	quicCfg := &quic.Config{
		MaxIdleTimeout:                 45 * time.Second,
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIncomingStreams:             int64(cfg.MaxStreams),
		MaxIncomingUniStreams:          int64(cfg.MaxStreams),
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 20 << 20,
		MaxConnectionReceiveWindow:     20 << 20,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           1400,
	}
	ln, err := tr.Listen(tlsCfg, quicCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	if cfg.UpLimiter == nil {
		cfg.UpLimiter = cfg.Limiter
	}
	if cfg.DownLimiter == nil {
		cfg.DownLimiter = cfg.Limiter
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:         cfg,
		uuid:        uuid,
		pc:          pc,
		tr:          tr,
		listener:    ln,
		globalSlots: make(chan struct{}, cfg.MaxStreams),
		ctx:         ctx,
		cancel:      cancel,
	}, nil
}

// Addr 返回实际绑定的本地 UDP 地址。
func (s *Server) Addr() net.Addr { return s.listener.Addr() }

// Serve 阻塞接收并服务 TUIC v5 客户端连接。
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stop()
	for {
		conn, err := s.listener.Accept(ctx)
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
		go s.handleConn(conn)
	}
}

// Close 关闭 TUIC v5 服务端监听与所有底层资源。
func (s *Server) Close() error {
	s.closedMu.Lock()
	if s.closed {
		s.closedMu.Unlock()
		return nil
	}
	s.closed = true
	s.closedMu.Unlock()
	s.cancel()
	return errors.Join(s.listener.Close(), s.tr.Close(), s.pc.Close())
}

type tuicConnSession struct {
	srv         *Server
	qc          *quic.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	authReady   chan struct{}
	authOnce    sync.Once
	authed      atomic.Bool
	reassembler *fragReassembler
	udpMu       sync.Mutex
	udpAssocs   map[uint16]*tuicServerUDPAssoc
	nextPktID   atomic.Uint32
}

type tuicServerUDPAssoc struct {
	assocID   uint16
	sess      *tuicConnSession
	uc        *net.UDPConn
	quicMode  atomic.Bool
	lastSeen  atomic.Int64
	closeOnce sync.Once
}

func (s *Server) handleConn(qc *quic.Conn) {
	cctx, ccancel := context.WithCancel(s.ctx)
	sess := &tuicConnSession{
		srv:         s,
		qc:          qc,
		ctx:         cctx,
		cancel:      ccancel,
		authReady:   make(chan struct{}),
		reassembler: newFragReassembler(),
		udpAssocs:   make(map[uint16]*tuicServerUDPAssoc),
	}
	defer func() {
		ccancel()
		sess.closeAllUDP()
		_ = qc.CloseWithError(0, "")
	}()

	// 若 8 秒内未完成 CmdAuthenticate 则强制关闭未认证连接
	authTimer := time.AfterFunc(8*time.Second, func() {
		if !sess.authed.Load() {
			_ = qc.CloseWithError(tuicAuthErrCode, "authentication timeout")
		}
	})
	defer authTimer.Stop()

	go sess.acceptUniLoop()
	go sess.acceptDatagramLoop()

	for {
		st, err := qc.AcceptStream(cctx)
		if err != nil {
			return
		}
		go sess.handleBiStream(st)
	}
}

func (sess *tuicConnSession) acceptUniLoop() {
	for {
		rs, err := sess.qc.AcceptUniStream(sess.ctx)
		if err != nil {
			return
		}
		go sess.handleUniStream(rs)
	}
}

func (sess *tuicConnSession) handleUniStream(rs *quic.ReceiveStream) {
	var hdr [2]byte
	if _, err := io.ReadFull(rs, hdr[:]); err != nil || hdr[0] != Version {
		rs.CancelRead(0)
		return
	}
	switch hdr[1] {
	case CmdAuthenticate:
		var body [48]byte
		if _, err := io.ReadFull(rs, body[:]); err != nil {
			_ = sess.qc.CloseWithError(tuicAuthErrCode, "bad auth frame")
			return
		}
		wantToken, err := ExportAuthToken(sess.qc.ConnectionState().TLS, sess.srv.uuid, sess.srv.cfg.Password)
		if err != nil {
			_ = sess.qc.CloseWithError(tuicAuthErrCode, "ekm failed")
			return
		}
		uuidOK := subtle.ConstantTimeCompare(body[:16], sess.srv.uuid[:]) == 1
		tokOK := subtle.ConstantTimeCompare(body[16:48], wantToken) == 1
		if !uuidOK || !tokOK {
			_ = sess.qc.CloseWithError(tuicAuthErrCode, "authentication failed")
			return
		}
		sess.authed.Store(true)
		sess.authOnce.Do(func() { close(sess.authReady) })

	case CmdPacket:
		if !sess.waitAuth() {
			rs.CancelRead(0)
			return
		}
		pkt, err := readUDPPacket(rs)
		if err != nil {
			rs.CancelRead(0)
			return
		}
		sess.handleUDPPacket(pkt, true)

	case CmdDissociate:
		if !sess.waitAuth() {
			rs.CancelRead(0)
			return
		}
		var idBuf [2]byte
		if _, err := io.ReadFull(rs, idBuf[:]); err != nil {
			return
		}
		sess.removeUDP(binary.BigEndian.Uint16(idBuf[:]), nil)

	case CmdHeartbeat:
		// uni-stream 心跳保持连接活跃
	default:
		rs.CancelRead(0)
	}
}

func (sess *tuicConnSession) acceptDatagramLoop() {
	dgramSem := make(chan struct{}, 64)
	for {
		msg, err := sess.qc.ReceiveDatagram(sess.ctx)
		if err != nil {
			return
		}
		if len(msg) < 2 || msg[0] != Version {
			continue
		}
		switch msg[1] {
		case CmdHeartbeat:
			continue
		case CmdPacket:
			if !sess.waitAuth() {
				continue
			}
			pkt, err := readUDPPacket(bytes.NewReader(msg[2:]))
			if err != nil {
				continue
			}
			select {
			case dgramSem <- struct{}{}:
				go func(p *udpPacketHeader) {
					defer func() { <-dgramSem }()
					sess.handleUDPPacket(p, false)
				}(pkt)
			default:
			}
		}
	}
}

func (sess *tuicConnSession) waitAuth() bool {
	if sess.authed.Load() {
		return true
	}
	select {
	case <-sess.authReady:
		return sess.authed.Load()
	case <-sess.ctx.Done():
		return false
	case <-time.After(8 * time.Second):
		return false
	}
}

func (sess *tuicConnSession) handleBiStream(st *quic.Stream) {
	if !sess.waitAuth() {
		_ = st.Close()
		return
	}
	select {
	case sess.srv.globalSlots <- struct{}{}:
		defer func() { <-sess.srv.globalSlots }()
	default:
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	var hdr [2]byte
	if _, err := io.ReadFull(st, hdr[:]); err != nil || hdr[0] != Version || hdr[1] != CmdConnect {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	host, port, _, hasAddr, err := readAddress(st)
	if err != nil || !hasAddr || host == "" || port == 0 {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	portStr := strconv.Itoa(int(port))
	target := net.JoinHostPort(host, portStr)

	dialCtx, cancel := context.WithTimeout(sess.ctx, sess.srv.cfg.DialTimeout)
	ips, status := sess.srv.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	if status != 0 || len(ips) == 0 {
		cancel()
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	upstream, err := sess.srv.cfg.Dialer.DialTargetTCP(dialCtx, ips, portStr)
	cancel()
	if err != nil {
		st.CancelRead(0)
		_ = st.Close()
		return
	}
	defer func() {
		st.CancelRead(0)
		_ = st.Close()
		_ = upstream.Close()
	}()

	if sess.srv.cfg.ActiveCounter != nil {
		sess.srv.cfg.ActiveCounter.Add(1)
		defer sess.srv.cfg.ActiveCounter.Add(-1)
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	idle := sess.srv.cfg.IdleTimeout

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		err := sess.copyLimited(upstream, st, sess.srv.cfg.UpLimiter, sess.srv.cfg.Uploaded, idle, &lastActive)
		if errors.Is(err, io.EOF) {
			if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
				return
			}
		}
		_ = upstream.Close()
	}()

	downErr := sess.copyLimited(st, upstream, sess.srv.cfg.DownLimiter, sess.srv.cfg.Downloaded, idle, &lastActive)
	if errors.Is(downErr, io.EOF) {
		_ = st.Close()
	} else {
		st.CancelWrite(0)
		_ = st.Close()
	}
	select {
	case <-upDone:
	case <-time.After(30 * time.Second):
		_ = upstream.Close()
		_ = st.Close()
	case <-sess.ctx.Done():
		_ = upstream.Close()
	}
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

func (sess *tuicConnSession) copyLimited(dst io.Writer, src io.Reader, limiter WaitLimiter, counter *atomic.Int64, idle time.Duration, lastActive *atomic.Int64) error {
	buf := make([]byte, 32<<10)
	rd, hasRD := src.(readDeadliner)
	for {
		if hasRD && idle > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(idle))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if limiter != nil {
				if werr := limiter.Wait(sess.ctx, n); werr != nil {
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
			if errors.As(rerr, &ne) && ne.Timeout() && idle > 0 && sess.ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
				continue
			}
			return rerr
		}
	}
}

func (sess *tuicConnSession) handleUDPPacket(pkt *udpPacketHeader, quicMode bool) {
	target, payload, ready := sess.reassembler.push(pkt)
	if !ready {
		return
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return
	}
	dialCtx, cancel := context.WithTimeout(sess.ctx, sess.srv.cfg.DialTimeout)
	ips, status := sess.srv.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	cancel()
	if status != 0 || len(ips) == 0 {
		return
	}
	var dstIP net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			dstIP = v4
			break
		}
	}
	if dstIP == nil {
		return
	}
	assoc := sess.getOrCreateUDP(pkt.assocID, quicMode)
	if assoc == nil {
		return
	}
	assoc.quicMode.Store(quicMode)
	assoc.lastSeen.Store(time.Now().UnixNano())
	if len(payload) > 0 && sess.srv.cfg.UpLimiter != nil {
		if err := sess.srv.cfg.UpLimiter.Wait(sess.ctx, len(payload)); err != nil {
			return
		}
	}
	if _, err := assoc.uc.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: pNum}); err == nil && sess.srv.cfg.Uploaded != nil {
		sess.srv.cfg.Uploaded.Add(int64(len(payload)))
	}
}

func (sess *tuicConnSession) getOrCreateUDP(assocID uint16, quicMode bool) *tuicServerUDPAssoc {
	sess.udpMu.Lock()
	defer sess.udpMu.Unlock()
	if sess.ctx.Err() != nil {
		return nil
	}
	if a, ok := sess.udpAssocs[assocID]; ok {
		return a
	}
	// 限制单连接 UDP 会话数量并强制 IPv4-only 全锥形出站套接字
	if len(sess.udpAssocs) >= 256 {
		return nil
	}
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	a := &tuicServerUDPAssoc{
		assocID: assocID,
		sess:    sess,
		uc:      uc,
	}
	a.quicMode.Store(quicMode)
	a.lastSeen.Store(time.Now().UnixNano())
	sess.udpAssocs[assocID] = a
	if sess.srv.cfg.ActiveCounter != nil {
		sess.srv.cfg.ActiveCounter.Add(1)
	}
	go a.readLoop()
	return a
}

func (sess *tuicConnSession) removeUDP(assocID uint16, expected *tuicServerUDPAssoc) {
	sess.udpMu.Lock()
	a := sess.udpAssocs[assocID]
	if a == nil || (expected != nil && a != expected) {
		sess.udpMu.Unlock()
		return
	}
	delete(sess.udpAssocs, assocID)
	sess.udpMu.Unlock()
	a.close()
}

func (sess *tuicConnSession) closeAllUDP() {
	sess.udpMu.Lock()
	list := make([]*tuicServerUDPAssoc, 0, len(sess.udpAssocs))
	for _, a := range sess.udpAssocs {
		list = append(list, a)
	}
	clear(sess.udpAssocs)
	sess.udpMu.Unlock()
	for _, a := range list {
		a.close()
	}
}

func (a *tuicServerUDPAssoc) close() {
	a.closeOnce.Do(func() {
		if a.sess.srv.cfg.ActiveCounter != nil {
			a.sess.srv.cfg.ActiveCounter.Add(-1)
		}
		_ = a.uc.Close()
	})
}

func (a *tuicServerUDPAssoc) readLoop() {
	defer a.sess.removeUDP(a.assocID, a)
	buf := make([]byte, 65535)
	for {
		_ = a.uc.SetReadDeadline(time.Now().Add(a.sess.srv.cfg.IdleTimeout))
		n, srcAddr, err := a.uc.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Since(time.Unix(0, a.lastSeen.Load())) < a.sess.srv.cfg.IdleTimeout {
					continue
				}
			}
			return
		}
		if a.sess.ctx.Err() != nil {
			return
		}
		a.lastSeen.Store(time.Now().UnixNano())
		if n > 0 && a.sess.srv.cfg.Limiter != nil {
			if werr := a.sess.srv.cfg.Limiter.Wait(a.sess.ctx, n); werr != nil {
				return
			}
		}
		if a.sess.srv.cfg.DownLimiter != nil {
			if werr := a.sess.srv.cfg.DownLimiter.Wait(a.sess.ctx, n); werr != nil {
				return
			}
		}
		if a.sess.srv.cfg.Downloaded != nil {
			a.sess.srv.cfg.Downloaded.Add(int64(n))
		}
		src := ""
		if srcAddr != nil {
			src = srcAddr.String()
		}
		a.sendBack(src, buf[:n])
	}
}

func (a *tuicServerUDPAssoc) sendBack(srcAddr string, payload []byte) {
	pktID := uint16(a.sess.nextPktID.Add(1))
	if a.quicMode.Load() {
		if len(payload) > 65507 {
			return
		}
		hdr, err := encodeUDPPacketHeader(a.assocID, pktID, 1, 0, uint16(len(payload)), srcAddr)
		if err != nil {
			return
		}
		us, err := a.sess.qc.OpenUniStream()
		if err != nil {
			return
		}
		_, _ = us.Write(hdr)
		if len(payload) > 0 {
			_, _ = us.Write(payload)
		}
		_ = us.Close()
		return
	}

	_ = sendDatagramChunks(a.sess.qc, a.assocID, pktID, srcAddr, payload)
}
