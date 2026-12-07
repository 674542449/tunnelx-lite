package lite

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/server"
)

type traffic struct {
	Uploaded   int64 `json:"uploaded"`
	Downloaded int64 `json:"downloaded"`
}

// Runtime 统筹独立多协议代理服务（TXWarp / VLESS+REALITY / Hysteria 2 / TUIC v5 / AnyTLS）与 HTTPS 管理面板。
type Runtime struct {
	Dir      Dir
	Restart  func() // 测试中可注入替换；生产环境退出后由 systemd 自动拉起
	mu       sync.Mutex
	cfg      Config
	id       Identity
	srv      *server.Server
	started  time.Time
	base     traffic
	logs     *ring
	auth     sessions
	proxyErr atomic.Value
}

func Open(d Dir) (*Runtime, error) {
	c, e := LoadRaw(d)
	if e != nil {
		return nil, e
	}
	if _, e = EnsureMultiProtocolIdentity(d, &c); e != nil {
		return nil, e
	}
	if e = c.Validate(); e != nil {
		return nil, e
	}
	id, e := LoadIdentity(d)
	if e != nil {
		return nil, e
	}
	srv, e := server.New(c.Server(d))
	if e != nil {
		return nil, e
	}
	r := &Runtime{Dir: d, cfg: c, id: id, srv: srv, started: time.Now(), logs: newRing(300), auth: newSessions()}
	r.Restart = func() { r.persist(); os.Exit(0) }
	var t traffic
	if config.Read(d.Traffic(), &t) == nil {
		r.base = t
	}
	return r, nil
}

// ProxyError is empty while the proxy listener is serving.
func (r *Runtime) ProxyError() string {
	a, _ := r.proxyErr.Load().(string)
	return a
}

func (r *Runtime) Totals() traffic {
	r.mu.Lock()
	defer r.mu.Unlock()
	return traffic{r.base.Uploaded + r.srv.Uploaded.Load(), r.base.Downloaded + r.srv.Downloaded.Load()}
}

func (r *Runtime) persist() {
	b, _ := json.Marshal(r.Totals())
	if e := writeFile(r.Dir.Traffic(), b); e != nil {
		log.Print("流量统计保存失败：", e)
	}
}

func (r *Runtime) resetTraffic() {
	r.mu.Lock()
	r.base = traffic{-r.srv.Uploaded.Load(), -r.srv.Downloaded.Load()}
	r.mu.Unlock()
	r.persist()
}

// Run 同时启动所有已启用协议的独立端口服务，并在管理面板端口透明分流 HTTPS 管理面板与 HTTP/HTTPS 订阅请求，直至 ctx 取消。
func (r *Runtime) Run(ctx context.Context) error {
	log.SetOutput(io.MultiWriter(os.Stderr, r.logs))
	cert, e := tls.LoadX509KeyPair(r.Dir.Cert(), r.Dir.Key())
	if e != nil {
		return e
	}
	panelNet := map[string]string{"ipv4": "tcp4", "ipv6": "tcp6"}[r.cfg.Inbound]
	if panelNet == "" {
		panelNet = "tcp"
	}
	panelLn, e := net.Listen(panelNet, ":"+strconv.Itoa(r.cfg.PanelPort))
	if e != nil {
		return e
	}
	tlsLn, httpLn, stopDemux := demuxPanelListener(panelLn)
	panelHTTPS := &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	panelHTTP := &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	proxyErrs, errs := make(chan error, 1), make(chan error, 2)
	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		proxyErrs <- r.srv.Serve(serveCtx)
	}()
	go func() { errs <- panelHTTPS.ServeTLS(tlsLn, "", "") }()
	go func() { errs <- panelHTTP.Serve(httpLn) }()

	var activeProtos []string
	if r.cfg.IsWarpEnabled() {
		activeProtos = append(activeProtos, fmt.Sprintf("TXWarp %d/TCP", r.cfg.Port))
	}
	if r.cfg.IsVLESSEnabled() {
		activeProtos = append(activeProtos, fmt.Sprintf("VLESS+REALITY(%s) %d/TCP", r.cfg.RealitySNI, r.cfg.VLESSPort))
	}
	if r.cfg.IsHy2Enabled() {
		activeProtos = append(activeProtos, fmt.Sprintf("Hysteria2 %d/UDP", r.cfg.Hy2Port))
	}
	if r.cfg.IsTUICEnabled() {
		activeProtos = append(activeProtos, fmt.Sprintf("TUICv5 %d/UDP", r.cfg.TUICPort))
	}
	if r.cfg.IsAnyTLSEnabled() {
		activeProtos = append(activeProtos, fmt.Sprintf("AnyTLS %d/TCP", r.cfg.AnyTLSPort))
	}
	log.Printf("txlite %s 已启动：%s；管理面板及订阅端口 %d/TCP", Version, strings.Join(activeProtos, " | "), r.cfg.PanelPort)

	shutdownPanel := func() {
		stopDemux()
		_ = panelHTTPS.Close()
		_ = panelHTTP.Close()
		cancelServe()
		<-proxyDone
		r.persist()
	}

	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdownPanel()
			return nil
		case e = <-proxyErrs:
			if ctx.Err() != nil {
				continue
			}
			if e == nil {
				e = errors.New("listener stopped")
			}
			msg := fmt.Sprintf("代理服务启动失败：%v。管理面板仍可正常访问，请在设置中调整端口或入站监听方式", e)
			r.proxyErr.Store(msg)
			log.Print(msg)
		case e = <-errs:
			shutdownPanel()
			if e == nil || errors.Is(e, http.ErrServerClosed) {
				e = errors.New("listener stopped")
			}
			return e
		case <-tick.C:
			r.persist()
		}
	}
}

type prefixConn struct {
	net.Conn
	first    byte
	hasFirst bool
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.hasFirst {
		p[0] = c.first
		c.hasFirst = false
		return 1, nil
	}
	return c.Conn.Read(p)
}

type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
	done <-chan struct{}
	stop func()
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	if l.stop != nil {
		l.stop()
	}
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// demuxPanelListener 根据首字节（0x16 为 TLS ClientHello）在同一 TCP 端口分流 HTTPS 面板与 HTTP 订阅流量。
func demuxPanelListener(base net.Listener) (net.Listener, net.Listener, func()) {
	done := make(chan struct{})
	tlsCh := make(chan net.Conn, 64)
	httpCh := make(chan net.Conn, 64)
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(done)
			_ = base.Close()
			for {
				select {
				case c := <-tlsCh:
					_ = c.Close()
				case c := <-httpCh:
					_ = c.Close()
				default:
					return
				}
			}
		})
	}
	peekSem := make(chan struct{}, 64)
	go func() {
		for {
			c, err := base.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					stop()
					return
				}
			}
			select {
			case peekSem <- struct{}{}:
			default:
				_ = c.Close()
				continue
			}
			go func(raw net.Conn) {
				defer func() { <-peekSem }()
				_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
				var b [1]byte
				n, err := io.ReadFull(raw, b[:])
				_ = raw.SetReadDeadline(time.Time{})
				if err != nil || n != 1 {
					_ = raw.Close()
					return
				}
				wrapped := &prefixConn{Conn: raw, first: b[0], hasFirst: true}
				target := httpCh
				if b[0] == 0x16 {
					target = tlsCh
				}
				select {
				case target <- wrapped:
				case <-done:
					_ = wrapped.Close()
				}
			}(c)
		}
	}()
	return &chanListener{ch: tlsCh, addr: base.Addr(), done: done, stop: stop},
		&chanListener{ch: httpCh, addr: base.Addr(), done: done, stop: stop},
		stop
}

// ring keeps the most recent log lines for the panel.
type ring struct {
	mu    sync.Mutex
	lines []string
	max   int
}

func newRing(n int) *ring { return &ring{max: n} }

func (g *ring) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		g.lines = append(g.lines, line)
	}
	if len(g.lines) > g.max {
		g.lines = append([]string(nil), g.lines[len(g.lines)-g.max:]...)
	}
	return len(p), nil
}

func (g *ring) Lines() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.lines...)
}
