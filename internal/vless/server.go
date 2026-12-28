package vless

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/reality"
)

// Limiter 与 server.Limiter / pulse.Limiter 同构（共享服务端总带宽限速）。
type Limiter interface {
	Wait(ctx context.Context, n int) error
}

// TargetDialer 由主 server.Server 提供，复用同一套仅 IPv4 落地出站、私网目标防护与 DNS 缓存。
type TargetDialer interface {
	ResolveTarget(ctx context.Context, host, target string) ([]net.IP, int)
	DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error)
	DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error)
}

// WarpRealityMagic 标识经由 REALITY TLS 1.3 握手后切入 TXWarp over REALITY 多路复用会话的魔数字节。
const WarpRealityMagic byte = 0x57

// ServerConfig 配置内置 VLESS + REALITY + Vision 服务端。
type ServerConfig struct {
	UUID        string
	PrivateKey  string
	ShortID     string
	Dest        string   // 伪装回落目标，如 "itunes.apple.com:443"
	ServerNames []string // 允许的伪装 SNI 列表
	DialTimeout time.Duration
	IdleTimeout time.Duration
	MaxStreams  int
	UpLimit     Limiter
	DownLimit   Limiter
	Dialer      TargetDialer
	Active      *atomic.Int64
	Uploaded    *atomic.Int64
	Downloaded  *atomic.Int64
	WarpOnly    bool // 仅接受 TXWarp over REALITY 会话（0x57），用于 TXWarp 独立端口隔离
	OnWarpConn  func(ctx context.Context, rc net.Conn)
	// DialDest 可选自定义回落目标拨号器（默认 TCP4/TCP 拨号，单测可注入本地回环服务器）。
	DialDest func(ctx context.Context, network, address string) (net.Conn, error)
}

// UnconnectedUDPDialer 为可选扩展接口：允许服务端为 XUDP (cmd=3) 创建支持 Full-Cone 多目标收发的未连接 UDP Socket。
type UnconnectedUDPDialer interface {
	ListenTargetUDP() (*net.UDPConn, error)
}

// Server 处理标准 VLESS + REALITY + Vision 连接（支持 TCP、UDP 与 Full-Cone XUDP）。
type Server struct {
	cfg     ServerConfig
	uuid    [16]byte
	rcfg    *reality.Config
	slots   chan struct{}
	hsSlots chan struct{}

	warpMu     sync.RWMutex
	onWarpConn func(context.Context, net.Conn)

	localActive     atomic.Int64
	localUploaded   atomic.Int64
	localDownloaded atomic.Int64
}

// NewServer 校验并初始化 VLESS + REALITY 服务端。
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("vless: target dialer required")
	}
	var uuidBytes [16]byte
	if !cfg.WarpOnly || strings.TrimSpace(cfg.UUID) != "" {
		var err error
		uuidBytes, err = ParseUUID(cfg.UUID)
		if err != nil {
			return nil, err
		}
	}
	privKey, err := ParseRealityPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	shortID, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, err
	}
	if cfg.Dest == "" {
		return nil, errors.New("vless: reality dest required")
	}
	if _, _, err := net.SplitHostPort(cfg.Dest); err != nil {
		cfg.Dest = net.JoinHostPort(cfg.Dest, "443")
	}
	if len(cfg.ServerNames) == 0 {
		host, _, _ := net.SplitHostPort(cfg.Dest)
		cfg.ServerNames = []string{strings.ToLower(strings.TrimSpace(host))}
	}
	sniMap := make(map[string]bool, len(cfg.ServerNames))
	for _, s := range cfg.ServerNames {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			sniMap[s] = true
		}
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = 2048
	}

	dialDest := cfg.DialDest
	if dialDest == nil {
		d := &net.Dialer{Timeout: 8 * time.Second}
		dialDest = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "" || network == "tcp" {
				network = "tcp4"
			}
			return d.DialContext(ctx, network, addr)
		}
	}

	shortIDs := map[[8]byte]bool{shortID: true}
	if cfg.ShortID == "" {
		shortIDs[[8]byte{}] = true
	}

	rcfg := &reality.Config{
		DialContext:            dialDest,
		Type:                   "tcp",
		Dest:                   cfg.Dest,
		ServerNames:            sniMap,
		PrivateKey:             privKey,
		MaxTimeDiff:            2 * time.Minute,
		ShortIds:               shortIDs,
		SessionTicketsDisabled: true,
	}

	s := &Server{
		cfg:        cfg,
		uuid:       uuidBytes,
		rcfg:       rcfg,
		slots:      make(chan struct{}, cfg.MaxStreams),
		hsSlots:    make(chan struct{}, 128),
		onWarpConn: cfg.OnWarpConn,
	}
	if s.cfg.Active == nil {
		s.cfg.Active = &s.localActive
	}
	if s.cfg.Uploaded == nil {
		s.cfg.Uploaded = &s.localUploaded
	}
	if s.cfg.Downloaded == nil {
		s.cfg.Downloaded = &s.localDownloaded
	}
	return s, nil
}

// StartDetect 启动 REALITY 官方目标站点握手后记录长度探测（若开机瞬间网络未就绪，后台自动退避重试）。
func (s *Server) StartDetect() {
	go func() {
		reality.DetectPostHandshakeRecordsLens(s.rcfg)
		for _, delay := range []time.Duration{6 * time.Second, 20 * time.Second, 60 * time.Second} {
			time.Sleep(delay)
			needRetry := false
			for sni := range s.rcfg.ServerNames {
				for _, alpn := range []string{"0", "1", "2"} {
					if _, ok := reality.GlobalPostHandshakeRecordsLens.Load(s.rcfg.Dest + " " + sni + " " + alpn); !ok {
						needRetry = true
						break
					}
				}
			}
			if !needRetry {
				return
			}
			reality.DetectPostHandshakeRecordsLens(s.rcfg)
		}
	}()
}

// MatchSNI 检查入站 TLS ClientHello SNI 是否属于本 REALITY 服务端。
func (s *Server) MatchSNI(sni string) bool {
	sni = strings.ToLower(strings.TrimSpace(sni))
	if sni == "" {
		return false
	}
	return s.rcfg.ServerNames[sni]
}

// SetWarpHandler 注册完成 REALITY 握手后首字节为 WarpRealityMagic 时转交 TXWarp 的处理器。
func (s *Server) SetWarpHandler(fn func(ctx context.Context, rc net.Conn)) {
	s.warpMu.Lock()
	s.onWarpConn = fn
	s.warpMu.Unlock()
}

// HandleConn 完成 REALITY 握手（非法探测自动透传至真实目标站），并处理 VLESS TCP / UDP / XUDP 及 TXWarp over REALITY。
func (s *Server) HandleConn(ctx context.Context, conn net.Conn) {
	// 限制并发 REALITY 握手/回落连接数，防止伪造 SNI 连接洪泛放大对伪装目标网站的出站拨号
	select {
	case s.hsSlots <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, 15*time.Second)
	stopHSClose := context.AfterFunc(hsCtx, func() { _ = conn.Close() })
	rc, err := reality.Server(hsCtx, conn, s.rcfg)
	hsTimedOut := !stopHSClose()
	hsCancel()
	<-s.hsSlots
	if err != nil || hsTimedOut {
		if rc != nil {
			_ = rc.Close()
		} else {
			_ = conn.Close()
		}
		return
	}

	// 读取并区分协议版本首字节（0x57 = TXWarp over REALITY；0x00 = VLESS v0）
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Second))
	var first [1]byte
	if _, err := io.ReadFull(rc, first[:]); err != nil {
		_ = rc.Close()
		return
	}
	if first[0] == WarpRealityMagic {
		_ = rc.SetReadDeadline(time.Time{})
		s.warpMu.RLock()
		onWarp := s.onWarpConn
		s.warpMu.RUnlock()
		if onWarp == nil {
			_ = rc.Close()
			return
		}
		onWarp(ctx, rc)
		return
	}
	if s.cfg.WarpOnly || first[0] != Version {
		_ = rc.Close()
		return
	}

	req, err := ReadRequest(io.MultiReader(bytes.NewReader(first[:]), rc))
	if err != nil {
		_ = rc.Close()
		return
	}
	_ = rc.SetReadDeadline(time.Time{})

	if subtle.ConstantTimeCompare(req.UUID[:], s.uuid[:]) != 1 {
		_ = rc.Close()
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		_ = rc.Close()
		return
	}
	s.cfg.Active.Add(1)
	defer s.cfg.Active.Add(-1)

	switch req.Command {
	case CommandTCP:
		s.serveTCP(ctx, rc, req)
	case CommandUDP:
		s.serveUDP(ctx, rc, req)
	case CommandMux:
		s.serveMux(ctx, rc, req)
	default:
		_ = rc.Close()
	}
}

func (s *Server) serveTCP(ctx context.Context, rc *reality.Conn, req *Request) {
	target := req.Target()
	if target == "" {
		_ = rc.Close()
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	ips, status := s.cfg.Dialer.ResolveTarget(dialCtx, req.Host, target)
	if status != 0 || len(ips) == 0 {
		cancel()
		// 本程序自研探测会在通过 UUID 鉴权后请求 127.0.0.1:9；此处不拨号外网，直接回发 VLESS v0 空响应头以确认 UUID 有效
		if req.Host == "127.0.0.1" && req.Port == 9 {
			_, _ = rc.Write([]byte{Version, 0x00})
		}
		_ = rc.Close()
		return
	}
	upstream, err := s.cfg.Dialer.DialTargetTCP(dialCtx, ips, strconv.Itoa(int(req.Port)))
	cancel()
	if err != nil {
		_ = rc.Close()
		return
	}
	defer upstream.Close()

	respConn := &responseConn{Conn: rc}
	var clientStream io.ReadWriteCloser = respConn
	var visionConn *VisionConn
	var closeWriteClient func() error = func() error {
		if cw, ok := net.Conn(rc).(closeWriteConn); ok {
			return cw.CloseWrite()
		}
		return nil
	}

	useVision := req.Flow == FlowVision || req.Flow == FlowVisionUDP443
	if useVision {
		vc, err := NewVisionConn(respConn, rc, req.UUID)
		if err != nil {
			_ = rc.Close()
			return
		}
		visionConn = vc
		clientStream = vc
		closeWriteClient = vc.CloseWrite
	}
	defer clientStream.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = upstream.Close()
		_ = clientStream.Close()
	})
	defer stop()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, 64<<10)
		for {
			// Vision 读侧切入裸 TCP 直通且无限速时，走 Linux splice(2) 零拷贝直通
			if visionConn != nil && s.cfg.UpLimit == nil && visionConn.CanSpliceRead() {
				if rawTCP, ok1 := visionConn.RawConn().(*net.TCPConn); ok1 {
					if upTCP, ok2 := upstream.(*net.TCPConn); ok2 {
						if err := spliceTCP(upTCP, rawTCP, s.cfg.IdleTimeout, &lastActive, s.cfg.Uploaded); err == nil {
							_ = upTCP.CloseWrite()
						} else {
							_ = upstream.Close()
						}
						return
					}
				}
			}
			_ = rc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
			n, rerr := clientStream.Read(buf)
			if n > 0 {
				lastActive.Store(time.Now().UnixNano())
				if s.cfg.UpLimit != nil {
					if err := s.cfg.UpLimit.Wait(ctx, n); err != nil {
						_ = upstream.Close()
						return
					}
				}
				_ = upstream.SetWriteDeadline(time.Now().Add(s.cfg.IdleTimeout))
				if _, werr := upstream.Write(buf[:n]); werr != nil {
					_ = clientStream.Close()
					return
				}
				lastActive.Store(time.Now().UnixNano())
				s.cfg.Uploaded.Add(int64(n))
			}
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < s.cfg.IdleTimeout {
					continue
				}
				if rerr == io.EOF {
					if tcp, ok := upstream.(*net.TCPConn); ok {
						_ = tcp.CloseWrite()
					}
				} else {
					_ = upstream.Close()
				}
				return
			}
		}
	}()

	downBuf := make([]byte, 64<<10)
	for {
		// Vision 写侧切入裸 TCP 直通且无限速时，走 Linux splice(2) 零拷贝直通
		if visionConn != nil && s.cfg.DownLimit == nil && visionConn.IsWriteDirect() {
			if rawTCP, ok1 := visionConn.RawConn().(*net.TCPConn); ok1 {
				if upTCP, ok2 := upstream.(*net.TCPConn); ok2 {
					if err := spliceTCP(rawTCP, upTCP, s.cfg.IdleTimeout, &lastActive, s.cfg.Downloaded); err == nil {
						_ = rawTCP.CloseWrite()
					} else {
						_ = upstream.Close()
						_ = rawTCP.Close()
					}
					break
				}
			}
		}
		_ = upstream.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		n, rerr := upstream.Read(downBuf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if s.cfg.DownLimit != nil {
				if err := s.cfg.DownLimit.Wait(ctx, n); err != nil {
					break
				}
			}
			if s.cfg.IdleTimeout > 0 {
				_ = rc.SetWriteDeadline(time.Now().Add(s.cfg.IdleTimeout))
			}
			if _, werr := clientStream.Write(downBuf[:n]); werr != nil {
				break
			}
			if s.cfg.IdleTimeout > 0 {
				_ = rc.SetWriteDeadline(time.Time{})
			}
			lastActive.Store(time.Now().UnixNano())
			s.cfg.Downloaded.Add(int64(n))
		}
		if rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < s.cfg.IdleTimeout {
				continue
			}
			if rerr == io.EOF {
				_ = respConn.FlushHeaderIfNeeded()
				_ = closeWriteClient()
			} else {
				_ = clientStream.Close()
			}
			break
		}
	}

	select {
	case <-upDone:
	case <-time.After(30 * time.Second):
		_ = upstream.Close()
	case <-ctx.Done():
	}
}

// spliceTCP 在 Linux 上通过 (*net.TCPConn).ReadFrom 触发内核态 splice(2) 零拷贝直通，
// 并使用双向共享的 lastActive 时间戳避免大文件下载/长直播在 120s 时误杀静默方向。
func spliceTCP(dst, src *net.TCPConn, idle time.Duration, lastActive *atomic.Int64, counter *atomic.Int64) error {
	const chunk = 4 << 20
	var lastDeadline time.Time
	for {
		if idle > 0 {
			now := time.Now()
			if now.Sub(lastDeadline) >= 5*time.Second {
				lastDeadline = now
				dl := now.Add(idle)
				_ = src.SetReadDeadline(dl)
				_ = dst.SetWriteDeadline(dl)
			}
		}
		n, err := dst.ReadFrom(io.LimitReader(src, chunk))
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			counter.Add(n)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && idle > 0 && time.Since(time.Unix(0, lastActive.Load())) < idle {
				lastDeadline = time.Time{}
				continue
			}
			return err
		}
		if n == 0 {
			return nil
		}
	}
}

func (s *Server) exchangeDNSOverTCP(ctx context.Context, ips []net.IP, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, errors.New("invalid DNS query length")
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	tc, err := s.cfg.Dialer.DialTargetTCP(dialCtx, ips, "53")
	cancel()
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	frame = append(frame, query...)
	if _, err := tc.Write(frame); err != nil {
		return nil, err
	}
	var rlenBuf [2]byte
	if _, err := io.ReadFull(tc, rlenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(rlenBuf[:]))
	if rlen < 12 {
		return nil, errors.New("short TCP DNS reply")
	}
	reply := make([]byte, rlen)
	if _, err := io.ReadFull(tc, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// serveUDPDNSOverTCP 在服务端已禁用出站 UDP 时，为 iOS 小火箭发来的 :53 DNS 报文无缝桥接至纯 TCP :53，
// 保证零 UDP 出站的前提下不影响手机端域名解析。
func (s *Server) serveUDPDNSOverTCP(ctx context.Context, rc *reality.Conn, req *Request, ips []net.IP) {
	respConn := &responseConn{Conn: rc}
	var stream io.ReadWriteCloser = respConn
	if req.Flow == FlowVision || req.Flow == FlowVisionUDP443 {
		vc, err := NewVisionConn(respConn, rc, req.UUID)
		if err != nil {
			_ = rc.Close()
			return
		}
		stream = vc
	}
	defer stream.Close()

	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()

	var lenBuf [2]byte
	pktBuf := make([]byte, 65535)
	for {
		_ = rc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			return
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen == 0 {
			continue
		}
		if _, err := io.ReadFull(stream, pktBuf[:plen]); err != nil {
			return
		}
		if s.cfg.UpLimit != nil {
			if err := s.cfg.UpLimit.Wait(ctx, plen); err != nil {
				return
			}
		}
		s.cfg.Uploaded.Add(int64(plen))
		reply, err := s.exchangeDNSOverTCP(ctx, ips, pktBuf[:plen])
		if err != nil {
			return
		}
		if s.cfg.DownLimit != nil {
			if err := s.cfg.DownLimit.Wait(ctx, len(reply)); err != nil {
				return
			}
		}
		out := make([]byte, 2+len(reply))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(reply)))
		copy(out[2:], reply)
		if _, err := stream.Write(out); err != nil {
			return
		}
		s.cfg.Downloaded.Add(int64(len(reply)))
	}
}

func (s *Server) serveUDP(ctx context.Context, rc *reality.Conn, req *Request) {
	target := req.Target()
	if target == "" {
		_ = rc.Close()
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	ips, status := s.cfg.Dialer.ResolveTarget(dialCtx, req.Host, target)
	cancel()
	if status != 0 || len(ips) == 0 {
		_ = rc.Close()
		return
	}
	uc, err := s.cfg.Dialer.DialTargetUDP(ips[0], int(req.Port))
	if err != nil {
		if req.Port == 53 {
			s.serveUDPDNSOverTCP(ctx, rc, req, ips)
			return
		}
		_ = rc.Close()
		return
	}
	defer uc.Close()

	respConn := &responseConn{Conn: rc}
	var stream io.ReadWriteCloser = respConn
	if req.Flow == FlowVision || req.Flow == FlowVisionUDP443 {
		vc, err := NewVisionConn(respConn, rc, req.UUID)
		if err != nil {
			_ = rc.Close()
			return
		}
		vc.DisableDirect()
		stream = vc
	}
	defer stream.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = uc.Close()
		_ = stream.Close()
	})
	defer stop()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var writeMu sync.Mutex
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		defer stream.Close()
		buf := make([]byte, 65535)
		for {
			_ = uc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
			n, rerr := uc.Read(buf)
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < s.cfg.IdleTimeout {
					continue
				}
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if s.cfg.DownLimit != nil {
				if err := s.cfg.DownLimit.Wait(ctx, n); err != nil {
					return
				}
			}
			frame := make([]byte, 2+n)
			binary.BigEndian.PutUint16(frame[0:2], uint16(n))
			copy(frame[2:], buf[:n])
			writeMu.Lock()
			_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
			_, werr := stream.Write(frame)
			_ = rc.SetWriteDeadline(time.Time{})
			writeMu.Unlock()
			if werr != nil {
				return
			}
			s.cfg.Downloaded.Add(int64(n))
		}
	}()

	var lenBuf [2]byte
	pktBuf := make([]byte, 65535)
	for {
		_ = rc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < s.cfg.IdleTimeout {
				continue
			}
			break
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen == 0 {
			continue
		}
		if _, err := io.ReadFull(stream, pktBuf[:plen]); err != nil {
			break
		}
		lastActive.Store(time.Now().UnixNano())
		if s.cfg.UpLimit != nil {
			if err := s.cfg.UpLimit.Wait(ctx, plen); err != nil {
				break
			}
		}
		_ = uc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := uc.Write(pktBuf[:plen]); err != nil {
			break
		}
		s.cfg.Uploaded.Add(int64(plen))
	}
	_ = uc.Close()
	<-downDone
}

// serveMux 实现标准 Full-Cone VLESS XUDP / Mux (CommandMux = 0x03)，
// 支持单会话多目标动态地址切换（STUN / WebRTC / QUIC / 联机游戏）与空闲超时回收。
func (s *Server) serveMux(ctx context.Context, rc *reality.Conn, req *Request) {
	respConn := &responseConn{Conn: rc}
	var stream io.ReadWriteCloser = respConn
	if req.Flow == FlowVision || req.Flow == FlowVisionUDP443 {
		vc, err := NewVisionConn(respConn, rc, req.UUID)
		if err != nil {
			_ = rc.Close()
			return
		}
		vc.DisableDirect()
		stream = vc
	}
	defer stream.Close()

	const (
		muxStatusNew       byte = 1
		muxStatusKeep      byte = 2
		muxStatusEnd       byte = 3
		muxStatusKeepAlive byte = 4
		muxOptData         byte = 1
		muxNetUDP          byte = 2
	)

	type muxUDP struct {
		conn        *net.UDPConn
		cancel      context.CancelFunc
		mu          sync.Mutex
		defAddr     *net.UDPAddr
		cache       map[string]*net.UDPAddr
		lastActive  atomic.Int64
		peerClosed  atomic.Bool
	}

	listenUDP := func() (*net.UDPConn, error) {
		if ud, ok := s.cfg.Dialer.(UnconnectedUDPDialer); ok {
			return ud.ListenTargetUDP()
		}
		return net.ListenUDP("udp4", nil)
	}

	resolveUDPAddr := func(u *muxUDP, host string, port uint16) (*net.UDPAddr, bool) {
		key := net.JoinHostPort(host, strconv.Itoa(int(port)))
		u.mu.Lock()
		if cached, ok := u.cache[key]; ok {
			u.defAddr = cached
			u.mu.Unlock()
			return cached, true
		}
		u.mu.Unlock()

		dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
		ips, st := s.cfg.Dialer.ResolveTarget(dialCtx, host, key)
		cancel()
		if st != 0 || len(ips) == 0 {
			return nil, false
		}
		ua := &net.UDPAddr{IP: ips[0], Port: int(port)}
		u.mu.Lock()
		if len(u.cache) >= 64 {
			clear(u.cache)
		}
		u.cache[key] = ua
		u.defAddr = ua
		u.mu.Unlock()
		return ua, true
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var writeMu sync.Mutex
	var mapMu sync.Mutex
	sessions := map[uint16]*muxUDP{}
	closeAll := func() {
		mapMu.Lock()
		for id, u := range sessions {
			delete(sessions, id)
			u.peerClosed.Store(true)
			u.cancel()
			_ = u.conn.Close()
		}
		mapMu.Unlock()
	}
	defer closeAll()

	stop := context.AfterFunc(ctx, func() {
		closeAll()
		_ = stream.Close()
	})
	defer stop()

	writeMuxEnd := func(sid uint16) {
		var frame [6]byte
		binary.BigEndian.PutUint16(frame[0:2], 4)
		binary.BigEndian.PutUint16(frame[2:4], sid)
		frame[4] = muxStatusEnd
		frame[5] = 0
		writeMu.Lock()
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = stream.Write(frame[:])
		_ = rc.SetWriteDeadline(time.Time{})
		writeMu.Unlock()
	}

	var hdr [6]byte // metaLen(2) + sid(2) + status(1) + opt(1)
	for {
		_ = rc.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		if _, err := io.ReadFull(stream, hdr[:]); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < s.cfg.IdleTimeout {
				continue
			}
			return
		}
		lastActive.Store(time.Now().UnixNano())
		metaLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		if metaLen < 4 {
			// 非法 metaLen 会导致后续字节错位，直接中止连接
			return
		}
		sid := binary.BigEndian.Uint16(hdr[2:4])
		status := hdr[4]
		opt := hdr[5]

		var netType byte
		var dstHost string
		var dstPort uint16
		if metaLen > 4 {
			meta := make([]byte, metaLen-4)
			if _, err := io.ReadFull(stream, meta); err != nil {
				return
			}
			if len(meta) >= 4 {
				netType = meta[0]
				if h, p, err := readPortThenAddress(bytes.NewReader(meta[1:])); err == nil {
					dstHost, dstPort = h, p
				}
			}
		}

		var payload []byte
		if opt&muxOptData != 0 {
			var plenBuf [2]byte
			if _, err := io.ReadFull(stream, plenBuf[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(plenBuf[:]))
			if plen > 0 {
				payload = make([]byte, plen)
				if _, err := io.ReadFull(stream, payload); err != nil {
					return
				}
			}
		}

		switch status {
		case muxStatusKeepAlive:
			continue
		case muxStatusEnd:
			mapMu.Lock()
			if u, ok := sessions[sid]; ok {
				delete(sessions, sid)
				u.peerClosed.Store(true)
				u.cancel()
				_ = u.conn.Close()
			}
			mapMu.Unlock()
			continue
		case muxStatusNew:
			if netType != muxNetUDP || dstHost == "" || dstPort == 0 {
				writeMuxEnd(sid)
				continue
			}
			uc, err := listenUDP()
			if err != nil {
				if dstPort == 53 && len(payload) > 0 {
					dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
					ips, st := s.cfg.Dialer.ResolveTarget(dialCtx, dstHost, net.JoinHostPort(dstHost, "53"))
					cancel()
					if st == 0 && len(ips) > 0 {
						s.cfg.Uploaded.Add(int64(len(payload)))
						if reply, rerr := s.exchangeDNSOverTCP(ctx, ips, payload); rerr == nil {
							if addrBytes, aerr := appendPortThenAddress(nil, ips[0].String(), 53); aerr == nil {
								metaBodyLen := 2 + 1 + 1 + 1 + len(addrBytes)
								frame := make([]byte, 0, 2+metaBodyLen+2+len(reply))
								frame = binary.BigEndian.AppendUint16(frame, uint16(metaBodyLen))
								frame = binary.BigEndian.AppendUint16(frame, sid)
								frame = append(frame, muxStatusKeep, muxOptData, muxNetUDP)
								frame = append(frame, addrBytes...)
								frame = binary.BigEndian.AppendUint16(frame, uint16(len(reply)))
								frame = append(frame, reply...)
								writeMu.Lock()
								_, _ = stream.Write(frame)
								writeMu.Unlock()
								s.cfg.Downloaded.Add(int64(len(reply)))
							}
						}
					}
				}
				writeMuxEnd(sid)
				continue
			}
			uctx, ucancel := context.WithCancel(ctx)
			ent := &muxUDP{conn: uc, cancel: ucancel, cache: make(map[string]*net.UDPAddr, 4)}
			ent.lastActive.Store(time.Now().UnixNano())
			if _, ok := resolveUDPAddr(ent, dstHost, dstPort); !ok {
				ucancel()
				_ = uc.Close()
				writeMuxEnd(sid)
				continue
			}
			mapMu.Lock()
			if old, ok := sessions[sid]; ok {
				old.peerClosed.Store(true)
				old.cancel()
				_ = old.conn.Close()
			}
			if len(sessions) >= 128 {
				mapMu.Unlock()
				ucancel()
				_ = uc.Close()
				writeMuxEnd(sid)
				continue
			}
			sessions[sid] = ent
			mapMu.Unlock()

			go func(id uint16, u *muxUDP) {
				defer func() {
					removedCurrent := false
					mapMu.Lock()
					if cur, ok := sessions[id]; ok && cur == u {
						delete(sessions, id)
						removedCurrent = true
					}
					mapMu.Unlock()
					u.cancel()
					_ = u.conn.Close()
					if removedCurrent && !u.peerClosed.Load() && ctx.Err() == nil {
						writeMuxEnd(id)
					}
				}()
				buf := make([]byte, 65535)
				for {
					_ = u.conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
					n, raddr, rerr := u.conn.ReadFromUDP(buf)
					if rerr != nil {
						var ne net.Error
						if errors.As(rerr, &ne) && ne.Timeout() && uctx.Err() == nil && time.Since(time.Unix(0, u.lastActive.Load())) < s.cfg.IdleTimeout {
							continue
						}
						return
					}
					if uctx.Err() != nil {
						return
					}
					now := time.Now().UnixNano()
					lastActive.Store(now)
					u.lastActive.Store(now)
					if s.cfg.DownLimit != nil {
						if err := s.cfg.DownLimit.Wait(uctx, n); err != nil {
							return
						}
					}
					srcHost := ""
					srcPort := uint16(0)
					if raddr != nil {
						srcHost = raddr.IP.String()
						srcPort = uint16(raddr.Port)
					}
					addrBytes, err := appendPortThenAddress(nil, srcHost, srcPort)
					if err != nil {
						return
					}
					metaBodyLen := 2 + 1 + 1 + 1 + len(addrBytes)
					frame := make([]byte, 0, 2+metaBodyLen+2+n)
					frame = binary.BigEndian.AppendUint16(frame, uint16(metaBodyLen))
					frame = binary.BigEndian.AppendUint16(frame, id)
					frame = append(frame, muxStatusKeep, muxOptData, muxNetUDP)
					frame = append(frame, addrBytes...)
					frame = binary.BigEndian.AppendUint16(frame, uint16(n))
					frame = append(frame, buf[:n]...)
					writeMu.Lock()
					_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
					_, werr := stream.Write(frame)
					_ = rc.SetWriteDeadline(time.Time{})
					writeMu.Unlock()
					if werr != nil {
						return
					}
					s.cfg.Downloaded.Add(int64(n))
				}
			}(sid, ent)
		}

		if len(payload) > 0 {
			mapMu.Lock()
			u := sessions[sid]
			mapMu.Unlock()
			if u != nil {
				var targetAddr *net.UDPAddr
				if status == muxStatusKeep && dstHost != "" && dstPort != 0 {
					// Full-Cone XUDP：同一 sid 在 Keep 帧中切换到新目标地址（经私网拦截与 IPv4 策略校验）
					var ok bool
					targetAddr, ok = resolveUDPAddr(u, dstHost, dstPort)
					if !ok {
						continue
					}
				} else {
					u.mu.Lock()
					targetAddr = u.defAddr
					u.mu.Unlock()
				}
				if targetAddr == nil {
					continue
				}
				u.lastActive.Store(time.Now().UnixNano())
				if s.cfg.UpLimit != nil {
					if err := s.cfg.UpLimit.Wait(ctx, len(payload)); err != nil {
						return
					}
				}
				_ = u.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := u.conn.WriteToUDP(payload, targetAddr); err == nil {
					s.cfg.Uploaded.Add(int64(len(payload)))
				}
			}
		}
	}
}
