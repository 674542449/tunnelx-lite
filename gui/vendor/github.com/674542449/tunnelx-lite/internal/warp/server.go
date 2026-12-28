package warp

import (
	"context"
	"crypto/ecdh"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// PeekConn 支持在消费字节前零破坏预读前 n 个字节（用于同端口多协议无损自动分流）。
type PeekConn interface {
	net.Conn
	Peek(n int) ([]byte, error)
}

// TargetDialer 抽象主服务器的 DNS 解析、私网拦截、优选 IP 与 TCP / UDP 流量拨号。
type TargetDialer interface {
	ResolveTarget(ctx context.Context, host, target string) (ips []net.IP, httpStatus int)
	DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error)
	DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error)
}

// WaitLimiter 抽象服务端全局带宽限速器。
type WaitLimiter interface {
	Wait(ctx context.Context, n int) error
}

// ServerConfig 配置 TXWarp 服务端实例。
type ServerConfig struct {
	PrivateKey    string
	Tokens        []string
	Dialer        TargetDialer
	DialTimeout   time.Duration
	IdleTimeout   time.Duration
	MaxLifetime   time.Duration
	MaxStreams    int
	ActiveCounter *atomic.Int64
	Uploaded      *atomic.Int64
	Downloaded    *atomic.Int64
	Limiter       WaitLimiter
	UpLimiter     WaitLimiter
	DownLimiter   WaitLimiter
}

// Server 处理同端口分流识别出的 TXWarp 客户端连接并转发 TCP / UDP 流。
type Server struct {
	cfg        ServerConfig
	privKey    *ecdh.PrivateKey
	tokHashes  [][32]byte
	replay     *replayGuard
	hsSem      chan struct{}
	streamSem  chan struct{}
	udpDialSem chan struct{}
}

var srvBufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func NewServer(cfg ServerConfig) (*Server, error) {
	priv, _, _, err := parsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	var hashes [][32]byte
	for _, t := range cfg.Tokens {
		if t != "" {
			hashes = append(hashes, hashToken(t))
		}
	}
	if len(hashes) == 0 {
		return nil, errors.New("TXWarp server requires at least one token")
	}
	if cfg.Dialer == nil {
		return nil, errors.New("TXWarp server requires TargetDialer")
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
	if cfg.UpLimiter == nil {
		cfg.UpLimiter = cfg.Limiter
	}
	if cfg.DownLimiter == nil {
		cfg.DownLimiter = cfg.Limiter
	}
	return &Server{
		cfg:        cfg,
		privKey:    priv,
		tokHashes:  hashes,
		replay:     newReplayGuard(),
		hsSem:      make(chan struct{}, 256),
		streamSem:  make(chan struct{}, cfg.MaxStreams),
		udpDialSem: make(chan struct{}, 128),
	}, nil
}

// TryHandleConn 在共用 TCP 端口上零破坏地检测并接管 TXWarp 连接：
//   - 若连接并非合法的 TXWarp 握手，返回 false 且 pc 中已预读的全部字节保持原位，交由主 HTTPS 服务原样处理；
//   - 若认证通过，接管连接直至会话结束并返回 true。
func (s *Server) TryHandleConn(ctx context.Context, pc PeekConn) bool {
	select {
	case s.hsSem <- struct{}{}:
	default:
		return false
	}
	_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
	ciphers, matched, err := serverTryHandshake(pc, s.privKey, s.tokHashes, s.replay)
	<-s.hsSem
	_ = pc.SetDeadline(time.Time{})
	if !matched {
		return false
	}
	if err != nil {
		_ = pc.Close()
		return true
	}

	sessDone := make(chan struct{})
	sess := newSession(pc, ciphers, false,
		func(st *Stream, waitAck bool) { s.serveTCP(ctx, st, waitAck) },
		func(us *UDPStream) { s.serveUDP(ctx, us) },
		func() { close(sessDone) },
	)
	stopCtx := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stopCtx()

	<-sessDone
	return true
}

// HandleRealityConn 接管已完成外层 REALITY TLS 1.3 握手的 TXWarp 会话（首字节 0x57 已由分流器消费）。
// 因外层已提供标准 TLS 1.3 加密与认证，内层直接运行免双重加密的轻量化多路流会话。
func (s *Server) HandleRealityConn(ctx context.Context, rc net.Conn) {
	select {
	case s.hsSem <- struct{}{}:
	default:
		_ = rc.Close()
		return
	}
	_ = rc.SetDeadline(time.Now().Add(8 * time.Second))
	err := serverVerifyRealityPreface(rc, rc, s.tokHashes)
	<-s.hsSem
	_ = rc.SetDeadline(time.Time{})
	if err != nil {
		_ = rc.Close()
		return
	}

	sessDone := make(chan struct{})
	sess := newSession(rc, nil, false,
		func(st *Stream, waitAck bool) { s.serveTCP(ctx, st, waitAck) },
		func(us *UDPStream) { s.serveUDP(ctx, us) },
		func() { close(sessDone) },
	)
	stopCtx := context.AfterFunc(ctx, func() { _ = sess.Close() })
	defer stopCtx()

	<-sessDone
}

func (s *Server) serveTCP(ctx context.Context, st *Stream, waitAck bool) {
	select {
	case s.streamSem <- struct{}{}:
		defer func() { <-s.streamSem }()
	default:
		if waitAck {
			_ = st.SendOpenAck(OpenStatusBadGateway)
		}
		_ = st.Close()
		return
	}
	if s.cfg.ActiveCounter != nil {
		s.cfg.ActiveCounter.Add(1)
		defer s.cfg.ActiveCounter.Add(-1)
	}

	target := st.Target()
	host, portStr, err := net.SplitHostPort(target)
	pNum, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil || pNum < 1 || pNum > 65535 || host == "" {
		if waitAck {
			_ = st.SendOpenAck(OpenStatusBadGateway)
		}
		_ = st.Close()
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	ips, status := s.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	if status != 0 || len(ips) == 0 {
		cancel()
		if waitAck {
			code := OpenStatusBadGateway
			if status == 403 {
				code = OpenStatusForbidden
			} else if status == 504 {
				code = OpenStatusTimeout
			}
			_ = st.SendOpenAck(code)
		}
		_ = st.Close()
		return
	}

	upstream, err := s.cfg.Dialer.DialTargetTCP(dialCtx, ips, portStr)
	cancel()
	if err != nil {
		if waitAck {
			code := OpenStatusBadGateway
			if errors.Is(err, context.DeadlineExceeded) || dialCtx.Err() != nil {
				code = OpenStatusTimeout
			}
			_ = st.SendOpenAck(code)
		}
		_ = st.Close()
		return
	}
	defer upstream.Close()

	if waitAck {
		if err := st.SendOpenAck(OpenStatusOK); err != nil {
			_ = st.Close()
			return
		}
	}

	if s.cfg.MaxLifetime > 0 {
		lt := time.AfterFunc(s.cfg.MaxLifetime, func() {
			_ = upstream.Close()
			_ = st.Close()
		})
		defer lt.Stop()
	}

	idle := s.cfg.IdleTimeout
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	upDone := make(chan error, 1)
	go func() {
		bp := srvBufPool.Get().(*[]byte)
		buf := *bp
		defer srvBufPool.Put(bp)
		var copyErr error
		for {
			_ = st.SetReadDeadline(time.Now().Add(idle))
			n, rerr := st.Read(buf)
			if n > 0 {
				lastActive.Store(time.Now().UnixNano())
				if s.cfg.UpLimiter != nil {
					if werr := s.cfg.UpLimiter.Wait(ctx, n); werr != nil {
						copyErr = werr
						break
					}
				}
				_ = upstream.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := upstream.Write(buf[:n]); werr != nil {
					copyErr = werr
					break
				}
				if s.cfg.Uploaded != nil {
					s.cfg.Uploaded.Add(int64(n))
				}
			}
			if rerr != nil {
				if rerr == io.EOF {
					break
				}
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() && ctx.Err() == nil {
					if time.Since(time.Unix(0, lastActive.Load())) < idle {
						continue
					}
				}
				copyErr = rerr
				break
			}
		}
		if copyErr == nil {
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		} else {
			_ = upstream.Close()
		}
		upDone <- copyErr
	}()

	bp := srvBufPool.Get().(*[]byte)
	buf := *bp
	var downErr error
	for {
		_ = upstream.SetReadDeadline(time.Now().Add(idle))
		n, rerr := upstream.Read(buf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if s.cfg.DownLimiter != nil {
				if werr := s.cfg.DownLimiter.Wait(ctx, n); werr != nil {
					downErr = werr
					break
				}
			}
			_ = st.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := st.Write(buf[:n]); werr != nil {
				downErr = werr
				break
			}
			if s.cfg.Downloaded != nil {
				s.cfg.Downloaded.Add(int64(n))
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() && ctx.Err() == nil {
				if time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
			}
			downErr = rerr
			break
		}
	}
	srvBufPool.Put(bp)

	if downErr == nil {
		_ = st.CloseWrite()
	} else {
		_ = upstream.Close()
		_ = st.Close()
	}

	select {
	case <-upDone:
	case <-ctx.Done():
	case <-time.After(30 * time.Second):
	}
	_ = st.Close()
}

func (s *Server) serveUDP(ctx context.Context, us *UDPStream) {
	select {
	case s.streamSem <- struct{}{}:
		defer func() { <-s.streamSem }()
	default:
		_ = us.Close()
		return
	}
	select {
	case s.udpDialSem <- struct{}{}:
	default:
		_ = us.Close()
		return
	}
	target := us.Target()
	host, portStr, err := net.SplitHostPort(target)
	pNum, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil || pNum < 1 || pNum > 65535 || host == "" {
		<-s.udpDialSem
		_ = us.Close()
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	ips, status := s.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	cancel()
	if status != 0 || len(ips) == 0 {
		<-s.udpDialSem
		_ = us.Close()
		return
	}
	uconn, err := s.cfg.Dialer.DialTargetUDP(ips[0], pNum)
	<-s.udpDialSem
	if err != nil {
		_ = us.Close()
		return
	}
	defer uconn.Close()
	defer us.Close()

	if s.cfg.ActiveCounter != nil {
		s.cfg.ActiveCounter.Add(1)
		defer s.cfg.ActiveCounter.Add(-1)
	}
	if s.cfg.MaxLifetime > 0 {
		lt := time.AfterFunc(s.cfg.MaxLifetime, func() {
			_ = uconn.Close()
			_ = us.Close()
		})
		defer lt.Stop()
	}

	flowCtx, cancelFlow := context.WithCancel(ctx)
	defer cancelFlow()

	idle := s.cfg.IdleTimeout
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		defer cancelFlow()
		for {
			pkt, rerr := us.Receive(flowCtx)
			if rerr != nil {
				_ = uconn.Close()
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if s.cfg.UpLimiter != nil && s.cfg.UpLimiter.Wait(flowCtx, len(pkt)) != nil {
				_ = uconn.Close()
				return
			}
			_ = uconn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, werr := uconn.Write(pkt); werr != nil {
				_ = uconn.Close()
				return
			}
			if s.cfg.Uploaded != nil {
				s.cfg.Uploaded.Add(int64(len(pkt)))
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = uconn.SetReadDeadline(time.Now().Add(idle))
		n, rerr := uconn.Read(buf)
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() && flowCtx.Err() == nil {
				if time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
			}
			break
		}
		lastActive.Store(time.Now().UnixNano())
		if s.cfg.DownLimiter != nil && s.cfg.DownLimiter.Wait(flowCtx, n) != nil {
			break
		}
		if err := us.Send(buf[:n]); err != nil {
			break
		}
		if s.cfg.Downloaded != nil {
			s.cfg.Downloaded.Add(int64(n))
		}
	}
	cancelFlow()
	_ = uconn.Close()
	_ = us.Close()
	<-upDone
}
