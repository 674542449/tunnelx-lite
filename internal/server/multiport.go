package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/674542449/tunnelx-lite/internal/anytls"
	"github.com/674542449/tunnelx-lite/internal/hy2"
	"github.com/674542449/tunnelx-lite/internal/tuic"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

func tuneTCPConn(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
}

func (s *Server) tcpNetwork() string {
	if s.Config.Network != "" {
		return s.Config.Network
	}
	return "tcp"
}

func (s *Server) udpNetwork() string {
	switch s.Config.Network {
	case "tcp4":
		return "udp4"
	case "tcp6":
		return "udp6"
	default:
		return "udp"
	}
}

// Serve 并行绑定并启动所有已启用的协议监听服务（TXWarp / VLESS+REALITY / Hysteria 2 / TUIC v5 / AnyTLS），
// 每个协议各自使用独立的 TCP 或 UDP 端口。
func (s *Server) Serve(ctx context.Context) error {
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	s.serveCtxMu.Lock()
	s.serveCtx = serveCtx
	s.serveCtxMu.Unlock()

	if f, err := s.openAccessLog(); err != nil {
		return err
	} else if f != nil {
		defer f.Close()
	}

	var certs []tls.Certificate
	if s.Config.Hy2Listen != "" || s.Config.TUICListen != "" || s.Config.AnyTLSListen != "" {
		var err error
		certs, err = s.Config.LoadTLSCertificates()
		if err != nil {
			return err
		}
	}

	type runner struct {
		name string
		addr string
		run  func(context.Context) error
		stop func()
	}
	var runners []runner
	cleanupAll := func() {
		for i := len(runners) - 1; i >= 0; i-- {
			runners[i].stop()
		}
	}

	// 1. TXWarp 独立 TCP 端口
	if s.Config.WarpListen != "" {
		warpSrv, err := s.NewWarpServer()
		if err != nil {
			cleanupAll()
			return fmt.Errorf("TXWarp 初始化失败：%w", err)
		}
		var warpReality *vless.Server
		if s.warpRealityConfigured() {
			warpReality, err = s.NewWarpRealityServer(warpSrv.HandleRealityConn)
			if err != nil {
				cleanupAll()
				return fmt.Errorf("TXWarp REALITY 初始化失败：%w", err)
			}
			warpReality.StartDetect()
		}
		ln, err := net.Listen(s.tcpNetwork(), s.Config.WarpListen)
		if err != nil {
			cleanupAll()
			return fmt.Errorf("TXWarp 端口 %s 监听失败：%w", s.Config.WarpListen, err)
		}
		s.addrMu.Lock()
		s.warpAddr = ln.Addr()
		s.addrMu.Unlock()
		runners = append(runners, runner{
			name: "TXWarp",
			addr: s.Config.WarpListen,
			stop: func() { _ = ln.Close() },
			run: func(rctx context.Context) error {
				return serveWarpTCPListener(rctx, ln, warpSrv, warpReality)
			},
		})
	}

	// 2. VLESS + REALITY + Vision 独立 TCP 端口
	if s.Config.VLESSListen != "" {
		vlessSrv, err := s.NewVLESSServer()
		if err != nil {
			cleanupAll()
			return fmt.Errorf("VLESS + REALITY 初始化失败：%w", err)
		}
		vlessSrv.StartDetect()
		ln, err := net.Listen(s.tcpNetwork(), s.Config.VLESSListen)
		if err != nil {
			cleanupAll()
			return fmt.Errorf("VLESS + REALITY 端口 %s 监听失败：%w", s.Config.VLESSListen, err)
		}
		s.addrMu.Lock()
		s.vlessAddr = ln.Addr()
		s.addrMu.Unlock()
		runners = append(runners, runner{
			name: "VLESS+REALITY",
			addr: s.Config.VLESSListen,
			stop: func() { _ = ln.Close() },
			run: func(rctx context.Context) error {
				return serveVLESSListener(rctx, ln, vlessSrv)
			},
		})
	}

	// 3. Hysteria 2 独立 UDP 端口
	if s.Config.Hy2Listen != "" {
		hySrv, err := hy2.NewServer(hy2.ServerConfig{
			Listen:         s.Config.Hy2Listen,
			Network:        s.udpNetwork(),
			Password:       s.Config.Hy2Password,
			Obfs:           s.Config.Hy2Obfs,
			ObfsPassword:   s.Config.Hy2ObfsPassword,
			Certificates:   certs,
			Dialer:         s,
			DialTimeout:    time.Duration(s.Config.DialTimeout) * time.Second,
			UDPIdleTimeout: time.Duration(s.Config.IdleTimeout) * time.Second,
			BandwidthLimit: s.Config.BandwidthLimit,
			Limiter:        s.sharedLimiter(),
			UpLimiter:      s.upLimit,
			DownLimiter:    s.downLimit,
			ActiveCounter:  &s.Active,
			Uploaded:       &s.Uploaded,
			Downloaded:     &s.Downloaded,
		})
		if err != nil {
			cleanupAll()
			return fmt.Errorf("Hysteria 2 端口 %s 监听失败：%w", s.Config.Hy2Listen, err)
		}
		s.addrMu.Lock()
		s.hy2Addr = hySrv.Addr()
		s.addrMu.Unlock()
		runners = append(runners, runner{
			name: "Hysteria2",
			addr: s.Config.Hy2Listen,
			stop: func() { _ = hySrv.Close() },
			run:  hySrv.Serve,
		})
	}

	// 4. TUIC v5 独立 UDP 端口
	if s.Config.TUICListen != "" {
		tuicSrv, err := tuic.NewServer(tuic.ServerConfig{
			Listen:        s.Config.TUICListen,
			Network:       s.udpNetwork(),
			UUID:          s.Config.TUICUUID,
			Password:      s.Config.TUICPassword,
			Certificates:  certs,
			Dialer:        s,
			DialTimeout:   time.Duration(s.Config.DialTimeout) * time.Second,
			IdleTimeout:   time.Duration(s.Config.IdleTimeout) * time.Second,
			MaxStreams:    max(256, s.Config.MaxConnections),
			Limiter:       s.sharedLimiter(),
			UpLimiter:     s.upLimit,
			DownLimiter:   s.downLimit,
			ActiveCounter: &s.Active,
			Uploaded:      &s.Uploaded,
			Downloaded:    &s.Downloaded,
		})
		if err != nil {
			cleanupAll()
			return fmt.Errorf("TUIC v5 端口 %s 监听失败：%w", s.Config.TUICListen, err)
		}
		s.addrMu.Lock()
		s.tuicAddr = tuicSrv.Addr()
		s.addrMu.Unlock()
		runners = append(runners, runner{
			name: "TUIC",
			addr: s.Config.TUICListen,
			stop: func() { _ = tuicSrv.Close() },
			run:  tuicSrv.Serve,
		})
	}

	// 5. AnyTLS 独立 TCP 端口
	if s.Config.AnyTLSListen != "" {
		anySrv, err := anytls.NewServer(anytls.ServerConfig{
			Listen:        s.Config.AnyTLSListen,
			Network:       s.tcpNetwork(),
			Password:      s.Config.AnyTLSPassword,
			Certificates:  certs,
			Dialer:        s,
			DialTimeout:   time.Duration(s.Config.DialTimeout) * time.Second,
			IdleTimeout:   time.Duration(s.Config.IdleTimeout) * time.Second,
			MaxStreams:    max(256, s.Config.MaxConnections),
			Limiter:       s.sharedLimiter(),
			UpLimiter:     s.upLimit,
			DownLimiter:   s.downLimit,
			ActiveCounter: &s.Active,
			Uploaded:      &s.Uploaded,
			Downloaded:    &s.Downloaded,
		})
		if err != nil {
			cleanupAll()
			return fmt.Errorf("AnyTLS 端口 %s 监听失败：%w", s.Config.AnyTLSListen, err)
		}
		s.addrMu.Lock()
		s.anytlsAddr = anySrv.Addr()
		s.addrMu.Unlock()
		runners = append(runners, runner{
			name: "AnyTLS",
			addr: s.Config.AnyTLSListen,
			stop: func() { _ = anySrv.Close() },
			run:  anySrv.Serve,
		})
	}

	if len(runners) == 0 {
		return errors.New("server: no protocol listeners configured")
	}

	errCh := make(chan error, len(runners))
	var wg sync.WaitGroup
	for _, r := range runners {
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.run(serveCtx); err != nil && serveCtx.Err() == nil {
				select {
				case errCh <- fmt.Errorf("%s（%s）异常退出：%w", r.name, r.addr, err):
				default:
				}
			}
		}()
	}

	var fatal error
	select {
	case <-ctx.Done():
	case fatal = <-errCh:
	}
	cancelServe()
	cleanupAll()
	wg.Wait()
	return fatal
}

func serveWarpTCPListener(ctx context.Context, ln net.Listener, warpSrv *warp.Server, warpReality *vless.Server) error {
	peekSem := make(chan struct{}, 512)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		tuneTCPConn(c)
		select {
		case peekSem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		go func(raw net.Conn) {
			release := sync.OnceFunc(func() { <-peekSem })
			defer release()

			pc := &peekConn{Conn: raw}
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			hdr, perr := pc.Peek(5)
			_ = pc.SetReadDeadline(time.Time{})
			if perr != nil && len(hdr) == 0 {
				_ = raw.Close()
				return
			}
			if warpReality != nil && len(hdr) == 5 && hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[2] <= 0x04 {
				release()
				warpReality.HandleConn(ctx, pc)
				return
			}
			release()
			if !warpSrv.TryHandleConn(ctx, pc) {
				_ = raw.Close()
			}
		}(c)
	}
}

func serveVLESSListener(ctx context.Context, ln net.Listener, vlessSrv *vless.Server) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		tuneTCPConn(c)
		go vlessSrv.HandleConn(ctx, c)
	}
}
