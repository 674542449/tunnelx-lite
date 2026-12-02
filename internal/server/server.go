package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"github.com/674542449/tunnelx-lite/internal/wire"
	"golang.org/x/net/http2"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	Config         config.Server
	auth           *config.Auth
	slots          chan struct{}
	HTTP           *http.Server
	TargetAttempts atomic.Int64
	Active         atomic.Int64
	Uploaded       atomic.Int64 // client to target bytes, all streams
	Downloaded     atomic.Int64
	Resolver       func(context.Context, string) ([]net.IP, error)
	Access         AccessController
	dns            *dnsCache
	accessLog      *slog.Logger
	serveCtxMu     sync.RWMutex
	serveCtx       context.Context
	// upLimit and downLimit apply BandwidthLimit to the whole server, so a
	// client cannot exceed it by opening more connections.
	upLimit, downLimit *Limiter
}

func (s *Server) serverContext() context.Context {
	s.serveCtxMu.RLock()
	ctx := s.serveCtx
	s.serveCtxMu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func New(c config.Server) (*Server, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	tlsCfg, e := c.TLS()
	if e != nil {
		return nil, e
	}
	s := &Server{Config: c, auth: config.NewAuth(c.Tokens), slots: make(chan struct{}, c.MaxConnections)}
	lookupFn := DefaultLookup
	if c.OutboundIP == "ipv4" {
		lookupFn = DefaultLookupIPv4
	}
	s.Resolver = lookupFn
	if c.DNSCacheTTL > 0 {
		s.dns = &dnsCache{ttl: time.Duration(c.DNSCacheTTL) * time.Second, entries: map[string]dnsCacheEntry{}, inflight: map[string]*dnsInflight{}, lookup: lookupFn}
		s.Resolver = s.dns.Lookup
	}
	_ = tlsCfg
	if c.BandwidthLimit > 0 {
		s.upLimit, s.downLimit = NewLimiter(c.BandwidthLimit), NewLimiter(c.BandwidthLimit)
	}
	return s, nil
}

func (s *Server) Serve(ctx context.Context) error {
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	s.serveCtxMu.Lock()
	s.serveCtx = serveCtx
	s.serveCtxMu.Unlock()
	if s.Config.AccessLog != "" {
		f, e := os.OpenFile(s.Config.AccessLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			return fmt.Errorf("access log: %w", e)
		}
		defer f.Close()
		s.accessLog = slog.New(slog.NewJSONHandler(f, nil))
	}
	tlsCfg, e := s.Config.TLS()
	if e != nil {
		return e
	}
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	s.HTTP = &http.Server{Addr: s.Config.Listen, TLSConfig: tlsCfg, Handler: s, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	if e = http2.ConfigureServer(s.HTTP, &http2.Server{MaxConcurrentStreams: 512, MaxReadFrameSize: 256 << 10, MaxUploadBufferPerConnection: 32 << 20, MaxUploadBufferPerStream: 8 << 20, IdleTimeout: 120 * time.Second}); e != nil {
		return e
	}
	// Disable exact-record mode immediately on HTTP/2 connections so only
	// Vision HTTP/1.1 handshakes pay record-boundary reads.
	if h2Fn := s.HTTP.TLSNextProto["h2"]; h2Fn != nil {
		s.HTTP.TLSNextProto["h2"] = func(hs *http.Server, c *tls.Conn, h http.Handler) {
			if ec, ok := c.NetConn().(*wire.ExactRecordConn); ok {
				ec.DisableExact()
			}
			h2Fn(hs, c, h)
		}
	}
	errs := make(chan error, 1)
	network := s.Config.Network
	if network == "" {
		network = "tcp"
	}
	ln, e := net.Listen(network, s.Config.Listen)
	if e != nil {
		return e
	}
	if s.realityConfigured() || s.warpConfigured() {
		var vlessSrv *vless.Server
		if s.realityConfigured() {
			var verr error
			vlessSrv, verr = s.NewVLESSServer()
			if verr != nil {
				ln.Close()
				return verr
			}
			vlessSrv.StartDetect()
		}
		var warpSrv *warp.Server
		if s.warpConfigured() {
			var werr error
			warpSrv, werr = s.NewWarpServer()
			if werr != nil {
				ln.Close()
				return werr
			}
		}
		txLn := newChanListener(ln.Addr())
		peekSem := make(chan struct{}, 512)
		go func() { errs <- s.HTTP.ServeTLS(txLn, "", "") }()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					if serveCtx.Err() == nil {
						select {
						case errs <- aerr:
						default:
						}
					}
					return
				}
				if tcp, ok := c.(*net.TCPConn); ok {
					_ = tcp.SetNoDelay(true)
					_ = tcp.SetKeepAlive(true)
					_ = tcp.SetKeepAlivePeriod(30 * time.Second)
				}
				select {
				case peekSem <- struct{}{}:
				default:
					_ = c.Close()
					continue
				}
				go func(raw net.Conn) {
					releasePeek := sync.OnceFunc(func() { <-peekSem })
					defer releasePeek()

					pc := &peekConn{Conn: raw}
					_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
					hdr, perr := pc.Peek(5)
					_ = pc.SetReadDeadline(time.Time{})
					if perr != nil && len(hdr) == 0 {
						_ = raw.Close()
						return
					}

					// 分支 1：TLS 握手包（0x16 0x03 0x00..0x04） -> 按 SNI 分流至 VLESS+REALITY 或主站 txlite HTTPS
					if len(hdr) == 5 && hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[2] <= 0x04 {
						if vlessSrv != nil {
							sni, serr := peekClientHelloSNIFromConn(pc, 5*time.Second)
							if serr != nil {
								_ = raw.Close()
								return
							}
							if vlessSrv.MatchSNI(sni) {
								releasePeek()
								vlessSrv.HandleConn(serveCtx, pc)
								return
							}
						}
						releasePeek()
						txLn.Push(wire.NewExactRecordConn(pc))
						return
					}

					// 分支 2：非 TLS 且非明文 HTTP 探针 -> 零破坏尝试认证 TXWarp（失败则已读字节原封不动转交主站 HTTPS）
					if warpSrv != nil && !isCleartextHTTPPrefix(hdr) {
						releasePeek()
						if warpSrv.TryHandleConn(serveCtx, pc) {
							return
						}
						txLn.Push(wire.NewExactRecordConn(pc))
						return
					}

					releasePeek()
					txLn.Push(wire.NewExactRecordConn(pc))
				}(c)
			}
		}()
		select {
		case <-ctx.Done():
		case e = <-errs:
		}
		cancelServe()
		ln.Close()
		txLn.Close()
		s.HTTP.Close()
		return e
	}
	go func() { errs <- s.HTTP.ServeTLS(tcpTuneListener{ln}, "", "") }()
	select {
	case <-ctx.Done():
	case e = <-errs:
	}
	// Cancel hijacked direct TCP tunnels and close HTTP/2 streams promptly.
	cancelServe()
	s.HTTP.Close()
	return e
}

type tcpTuneListener struct{ net.Listener }

func (l tcpTuneListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	return wire.NewExactRecordConn(c), nil
}
func (s *Server) public(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", 405)
		return
	}
	if s.Config.PublicDir != "" {
		http.FileServer(http.Dir(s.Config.PublicDir)).ServeHTTP(w, r)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == "GET" {
		io.WriteString(w, "<!doctype html><html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Network service</title><body><main><h1>Network service</h1><p>This HTTPS service is online.</p></main></body></html>")
	}
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.Config.ManagedOnly || !s.auth.Valid(r.Header.Values("Authorization")) {
		var p Permit
		var ok bool
		if s.Access != nil {
			p, ok = s.Access.Authorize(r.Context(), r.Header.Values("Authorization"), r.Header.Get("Tunnelx-Device"))
		}
		if !ok {
			s.public(w, r)
			return
		}
		defer p.Close()
		r = r.WithContext(context.WithValue(p.Context(), permitKey{}, p))
	}
	// Anonymous probes must see only the public site, never proxy state.
	if r.Method == "GET" && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"status":"ok","active":%d}`, s.Active.Load())
		return
	}
	w.Header().Set("Tunnelx-Version", config.Version)
	w.Header().Set("Tunnelx-Vision", "1")
	if r.Header.Get("Tunnelx-Version") != config.Version {
		http.Error(w, "Bad Request", 400)
		return
	}
	if r.Method != "CONNECT" {
		s.public(w, r)
		return
	}
	proto := r.Header.Get(":protocol")
	if r.ProtoMajor != 2 && !(r.ProtoMajor == 1 && proto == "") {
		http.Error(w, "HTTP Version Not Supported", 505)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "Too Many Requests", 429)
		return
	}
	s.Active.Add(1)
	defer s.Active.Add(-1)
	target := r.Host
	if proto != "" {
		if proto != "connect-udp" {
			http.Error(w, "Not Implemented", 501)
			return
		}
		var e error
		target, e = UDPAddress(r.URL)
		if e != nil {
			http.Error(w, "Bad Request", 400)
			return
		}
		if r.Header.Get("Capsule-Protocol") != "?1" {
			http.Error(w, "Bad Request", 400)
			return
		}
	}
	host, port, e := net.SplitHostPort(target)
	p, pe := strconv.Atoi(port)
	if e != nil || pe != nil || p < 1 || p > 65535 || host == "" {
		http.Error(w, "Bad Request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.Config.DialTimeout)*time.Second)
	defer cancel()
	addresses, status := s.resolve(ctx, host, target)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if proto == "connect-udp" {
		s.udp(w, r, addresses[0], p)
		return
	}
	tcpNet := "tcp"
	if s.Config.OutboundIP == "ipv4" {
		tcpNet = "tcp4"
	} else if s.Config.OutboundIP == "ipv6" {
		tcpNet = "tcp6"
	}
	conn, e := dialTarget(ctx, tcpNet, addresses, port)
	if e != nil {
		status = 502
		if errors.Is(e, context.DeadlineExceeded) || ctx.Err() != nil {
			status = 504
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	defer conn.Close()
	if s.Config.MaxLifetime > 0 {
		lt := time.AfterFunc(time.Duration(s.Config.MaxLifetime)*time.Second, func() { conn.Close() })
		defer lt.Stop()
	}
	if r.ProtoMajor == 1 {
		s.serveDirectTCP(w, r, target, conn)
		return
	}
	w.WriteHeader(200)
	http.NewResponseController(w).Flush()
	cleanup := joinCancellation(r.Context(), func() {
		conn.Close()
		r.Body.Close()
		http.NewResponseController(w).SetWriteDeadline(time.Now())
	})
	defer cleanup()
	idle := time.Duration(s.Config.IdleTimeout) * time.Second
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	ic := newIdleConn(conn, idle, &lastActive)
	upLimit, downLimit := s.limiters(r.Context())
	var upBytes, downBytes atomic.Int64
	proxyStart := time.Now()
	up := make(chan error, 1)
	go func() {
		buf := getRelayBuf()
		defer putRelayBuf(buf)
		var reader io.Reader = r.Body
		if upLimit != nil {
			reader = throttledReader{r: reader, l: upLimit, ctx: r.Context()}
		}
		if p := permit(r.Context()); p != nil {
			reader = accountReader{reader: reader, access: p, upload: true}
		}
		reader = countReader{r: reader, n: &upBytes, total: &s.Uploaded}
		_, e := io.CopyBuffer(ic, reader, *buf)
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		up <- e
	}()
	var reader io.Reader = ic
	if downLimit != nil {
		reader = throttledReader{r: reader, l: downLimit, ctx: r.Context()}
	}
	if p := permit(r.Context()); p != nil {
		reader = accountReader{reader: reader, access: p}
	}
	reader = countReader{r: reader, n: &downBytes, total: &s.Downloaded}
	downBuf := getRelayBuf()
	_, downErr := io.CopyBuffer(flushWriter{w: w}, reader, *downBuf)
	putRelayBuf(downBuf)
	if downErr != nil {
		conn.Close()
		r.Body.Close()
	}
	// HTTP/2 can only end the response by returning, which also stops reading
	// the request. Once the target has finished, the client still gets its EOF
	// promptly (close-delimited HTTP responses rely on it) after a short grace
	// period for the last uploaded bytes.
	select {
	case <-up:
	case <-r.Context().Done():
	case <-time.After(h2EOFGrace):
	}
	if s.accessLog != nil {
		s.accessLog.Info("proxy", "target", target, "proto", "tcp", "upload", upBytes.Load(), "download", downBytes.Load(), "duration_ms", time.Since(proxyStart).Milliseconds())
	}
}

// h2EOFGrace bounds how long an HTTP/2 flow whose target has closed waits for
// the client's upload before ending the response.
var h2EOFGrace = 2 * time.Second

// tcpHalfCloseGrace allows asymmetric TCP half-close uploads on dedicated direct TCP tunnels.
var tcpHalfCloseGrace = 30 * time.Second

// serveDirectTCP hijacks an HTTP/1.1 CONNECT over TLS 1.3 into a raw bidirectional
// stream: one dedicated TCP socket + kernel BBR congestion window per flow, with
// zero HTTP/2 framing, flow-control window, or head-of-line blocking overhead.
// When the client negotiates Tunnelx-Vision: 1, inner TLS 1.3 flows peel off
// outer TLS after handshake and switch to Linux splice(2) zero-copy forwarding.
func (s *Server) serveDirectTCP(w http.ResponseWriter, r *http.Request, target string, conn net.Conn) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Internal Server Error", 500)
		return
	}
	clientConn, rw, e := hj.Hijack()
	if e != nil {
		return
	}
	var ec *wire.ExactRecordConn
	if tc, ok := clientConn.(*tls.Conn); ok {
		ec, _ = tc.NetConn().(*wire.ExactRecordConn)
	}
	useVision := r.Header.Get("Tunnelx-Vision") == "1" && ec != nil
	if !useVision && ec != nil {
		ec.DisableExact()
	}
	closeClient := func() {
		if useVision && ec != nil {
			// Close the raw TCP socket directly so we never write an outer TLS
			// close_notify alert into an active Vision direct stream.
			_ = ec.Raw().Close()
			return
		}
		_ = clientConn.Close()
	}
	defer closeClient()
	_ = clientConn.SetDeadline(time.Time{})

	resp := "HTTP/1.1 200 Connection Established\r\nTunnelx-Version: " + config.Version + "\r\n\r\n"
	if useVision {
		resp = "HTTP/1.1 200 Connection Established\r\nTunnelx-Version: " + config.Version + "\r\nTunnelx-Vision: 1\r\n\r\n"
	}
	if _, e = io.WriteString(clientConn, resp); e != nil {
		return
	}
	stopReq := context.AfterFunc(r.Context(), func() { conn.Close(); closeClient() })
	defer stopReq()
	stopSrv := context.AfterFunc(s.serverContext(), func() { conn.Close(); closeClient() })
	defer stopSrv()

	idle := time.Duration(s.Config.IdleTimeout) * time.Second
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	icUp := newIdleConn(conn, idle, &lastActive)
	icClient := newIdleConn(clientConn, idle, &lastActive)
	var clientReader io.Reader = icClient
	if n := rw.Reader.Buffered(); n > 0 {
		if peeked, pe := rw.Reader.Peek(n); pe == nil && len(peeked) > 0 {
			early := append([]byte(nil), peeked...)
			clientReader = io.MultiReader(bytes.NewReader(early), icClient)
		}
	}

	if useVision {
		s.relayVisionTCP(r, target, conn, icUp, clientConn, icClient, clientReader, ec, idle, &lastActive)
		return
	}

	upLimit, downLimit := s.limiters(r.Context())
	var upBytes, downBytes atomic.Int64
	proxyStart := time.Now()
	up := make(chan error, 1)
	go func() {
		buf := getRelayBuf()
		defer putRelayBuf(buf)
		var reader io.Reader = clientReader
		if upLimit != nil {
			reader = throttledReader{r: reader, l: upLimit, ctx: r.Context()}
		}
		if p := permit(r.Context()); p != nil {
			reader = accountReader{reader: reader, access: p, upload: true}
		}
		reader = countReader{r: reader, n: &upBytes, total: &s.Uploaded}
		_, err := io.CopyBuffer(icUp, reader, *buf)
		if err == nil {
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		} else {
			conn.Close()
		}
		up <- err
	}()

	var downReader io.Reader = icUp
	if downLimit != nil {
		downReader = throttledReader{r: downReader, l: downLimit, ctx: r.Context()}
	}
	if p := permit(r.Context()); p != nil {
		downReader = accountReader{reader: downReader, access: p}
	}
	downReader = countReader{r: downReader, n: &downBytes, total: &s.Downloaded}
	downBuf := getRelayBuf()
	_, downErr := io.CopyBuffer(icClient, downReader, *downBuf)
	putRelayBuf(downBuf)
	if downErr == nil {
		type closeWriter interface{ CloseWrite() error }
		if cw, ok := clientConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	} else {
		conn.Close()
		closeClient()
	}
	select {
	case <-up:
	case <-r.Context().Done():
	case <-time.After(tcpHalfCloseGrace):
	}
	if s.accessLog != nil {
		s.accessLog.Info("proxy", "target", target, "proto", "tcp/direct", "upload", upBytes.Load(), "download", downBytes.Load(), "duration_ms", time.Since(proxyStart).Milliseconds())
	}
}

func (s *Server) relayVisionTCP(r *http.Request, target string, upstream net.Conn, icUp *idleConn, clientConn net.Conn, icClient *idleConn, clientReader io.Reader, ec *wire.ExactRecordConn, idle time.Duration, lastActive *atomic.Int64) {
	vs := wire.NewVisionState()
	vr := wire.NewVisionReader(clientReader, ec, vs, false)
	vw := wire.NewVisionWriter(icClient, ec.Raw(), vs, false, nil)
	rawClient := ec.Raw()
	upLimit, downLimit := s.limiters(r.Context())
	p := permit(r.Context())
	var upBytes, downBytes atomic.Int64
	proxyStart := time.Now()

	up := make(chan error, 1)
	go func() {
		buf := getRelayBuf()
		defer putRelayBuf(buf)
		var upErr error
		for !vr.IsDirect() && !vr.IsOuterTLS() {
			n, re := vr.Read(*buf)
			if n > 0 {
				chunk := (*buf)[:n]
				if p != nil {
					if !p.Allowed() || charge(p, true, n) != n {
						upErr = context.Canceled
						break
					}
				}
				if upLimit != nil {
					if we := upLimit.Wait(r.Context(), n); we != nil {
						upErr = we
						break
					}
				}
				upBytes.Add(int64(n))
				s.Uploaded.Add(int64(n))
				if _, we := icUp.Write(chunk); we != nil {
					upErr = we
					break
				}
			}
			if re != nil {
				if re != io.EOF {
					upErr = re
				}
				break
			}
		}
		if upErr == nil && vr.IsDirect() {
			upErr = copyDirectTCP(upstream, rawClient, idle, &upBytes, &s.Uploaded, upLimit, p, true, r.Context(), lastActive)
		} else if upErr == nil && vr.IsOuterTLS() {
			var reader io.Reader = vr
			if upLimit != nil {
				reader = throttledReader{r: reader, l: upLimit, ctx: r.Context()}
			}
			if p != nil {
				reader = accountReader{reader: reader, access: p, upload: true}
			}
			reader = countReader{r: reader, n: &upBytes, total: &s.Uploaded}
			_, upErr = io.CopyBuffer(icUp, reader, *buf)
		}
		if upErr == nil {
			if tcp, ok := upstream.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
		} else {
			upstream.Close()
		}
		up <- upErr
	}()

	downBuf := getRelayBuf()
	var downErr error
	for !vw.IsDirect() && !vw.IsOuterTLS() {
		n, re := icUp.Read(*downBuf)
		if n > 0 {
			chunk := (*downBuf)[:n]
			if p != nil {
				if !p.Allowed() || charge(p, false, n) != n {
					downErr = context.Canceled
					break
				}
			}
			if downLimit != nil {
				if we := downLimit.Wait(r.Context(), n); we != nil {
					downErr = we
					break
				}
			}
			downBytes.Add(int64(n))
			s.Downloaded.Add(int64(n))
			if _, we := vw.Write(chunk); we != nil {
				downErr = we
				break
			}
		}
		if re != nil {
			if re != io.EOF {
				downErr = re
			}
			break
		}
	}
	if downErr == nil && vw.IsDirect() {
		putRelayBuf(downBuf)
		downBuf = nil
		downErr = copyDirectTCP(rawClient, upstream, idle, &downBytes, &s.Downloaded, downLimit, p, false, r.Context(), lastActive)
	} else if downErr == nil && vw.IsOuterTLS() {
		var reader io.Reader = icUp
		if downLimit != nil {
			reader = throttledReader{r: reader, l: downLimit, ctx: r.Context()}
		}
		if p != nil {
			reader = accountReader{reader: reader, access: p}
		}
		reader = countReader{r: reader, n: &downBytes, total: &s.Downloaded}
		_, downErr = io.CopyBuffer(icClient, reader, *downBuf)
	}
	if downBuf != nil {
		putRelayBuf(downBuf)
	}
	if downErr == nil {
		_ = vw.CloseWrite()
	} else {
		upstream.Close()
		_ = rawClient.Close()
	}
	select {
	case <-up:
	case <-r.Context().Done():
	case <-time.After(tcpHalfCloseGrace):
	}
	if s.accessLog != nil {
		proto := "tcp/vision"
		if vw.IsDirect() {
			proto = "tcp/vision-direct"
		}
		s.accessLog.Info("proxy", "target", target, "proto", proto, "upload", upBytes.Load(), "download", downBytes.Load(), "duration_ms", time.Since(proxyStart).Milliseconds())
	}
}

func UDPAddress(u *url.URL) (string, error) {
	p := strings.Split(u.EscapedPath(), "/")
	if len(p) != 7 || p[1] != ".well-known" || p[2] != "masque" || p[3] != "udp" || p[6] != "" {
		return "", errors.New("bad UDP URI")
	}
	host, e := url.PathUnescape(p[4])
	if e != nil || host == "" || strings.ContainsAny(host, "[]/%\\ \t\r\n") {
		return "", errors.New("bad UDP host")
	}
	port, e := url.PathUnescape(p[5])
	if e != nil {
		return "", e
	}
	return net.JoinHostPort(host, port), nil
}
func (s *Server) resolve(ctx context.Context, host, target string) ([]net.IP, int) {
	s.TargetAttempts.Add(1)
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		var e error
		ips, e = s.Resolver(ctx, host)
		if e != nil {
			if ctx.Err() != nil {
				return nil, 504
			}
			return nil, 502
		}
	}
	allow := false
	for _, a := range s.Config.AllowedPrivateTargets {
		if a == target {
			allow = true
		}
	}
	result := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		if !allow && (!a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
			continue
		}
		result = append(result, ip)
	}
	if len(result) == 0 {
		return nil, 403
	}
	if result = outboundOrder(result, s.Config.OutboundIP); len(result) == 0 {
		return nil, 502
	}
	// Preferences reorder only addresses returned by the current DNS lookup and
	// already admitted by the target filter. They never add or pin stale addresses.
	preferred := s.Config.PreferredTargetIPs[strings.ToLower(strings.TrimSuffix(host, "."))]
	if len(preferred) != 0 {
		ordered := make([]net.IP, 0, len(result))
		used := make([]bool, len(result))
		for _, address := range preferred {
			ip := net.ParseIP(address)
			for i, candidate := range result {
				if !used[i] && candidate.Equal(ip) {
					ordered = append(ordered, candidate)
					used[i] = true
				}
			}
		}
		for i, candidate := range result {
			if !used[i] {
				ordered = append(ordered, candidate)
			}
		}
		result = ordered
	}
	return result, 0
}

type flushWriter struct{ w http.ResponseWriter }

func (w flushWriter) Write(p []byte) (int, error) {
	n, e := w.w.Write(p)
	if e == nil {
		e = http.NewResponseController(w.w).Flush()
	}
	return n, e
}

// 256 KiB pooled relay buffers minimize syscall and GC overhead during
// high-speed TCP downloads and 4K video streaming.
var relayBufPool = sync.Pool{New: func() any { b := make([]byte, 256<<10); return &b }}

func getRelayBuf() *[]byte  { return relayBufPool.Get().(*[]byte) }
func putRelayBuf(b *[]byte) { relayBufPool.Put(b) }

type idleConn struct {
	net.Conn
	idle       time.Duration
	lastRead   atomic.Int64
	lastWrite  atomic.Int64
	lastActive *atomic.Int64
}

func newIdleConn(c net.Conn, idle time.Duration, lastActive *atomic.Int64) *idleConn {
	return &idleConn{Conn: c, idle: idle, lastActive: lastActive}
}

func (c *idleConn) Read(b []byte) (int, error) {
	for {
		if c.idle > 0 {
			now := time.Now()
			ns := now.UnixNano()
			if prev := c.lastRead.Load(); ns-prev >= int64(5*time.Second) || prev == 0 {
				c.lastRead.Store(ns)
				c.Conn.SetReadDeadline(now.Add(c.idle))
			}
		}
		n, err := c.Conn.Read(b)
		if n > 0 && c.lastActive != nil {
			c.lastActive.Store(time.Now().UnixNano())
		}
		if err != nil && n == 0 && c.idle > 0 && c.lastActive != nil && isNetTimeout(err) {
			if rem := c.idle - time.Since(time.Unix(0, c.lastActive.Load())); rem > 0 {
				now := time.Now()
				c.lastRead.Store(now.UnixNano())
				c.Conn.SetReadDeadline(now.Add(rem))
				continue
			}
		}
		return n, err
	}
}
func (c *idleConn) Write(b []byte) (int, error) {
	if c.idle > 0 {
		now := time.Now()
		ns := now.UnixNano()
		if prev := c.lastWrite.Load(); ns-prev >= int64(5*time.Second) || prev == 0 {
			c.lastWrite.Store(ns)
			c.Conn.SetWriteDeadline(now.Add(c.idle))
		}
	}
	n, err := c.Conn.Write(b)
	if n > 0 && c.lastActive != nil {
		c.lastActive.Store(time.Now().UnixNano())
	}
	return n, err
}
func (c *idleConn) CloseWrite() error {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

type pairRW struct {
	io.Reader
	io.Writer
}

func (s *Server) udp(w http.ResponseWriter, r *http.Request, ip net.IP, port int) {
	udpNet := "udp"
	if s.Config.OutboundIP == "ipv4" {
		udpNet = "udp4"
	} else if s.Config.OutboundIP == "ipv6" {
		udpNet = "udp6"
	}
	conn, e := net.DialUDP(udpNet, nil, &net.UDPAddr{IP: ip, Port: port})
	if e != nil {
		http.Error(w, "Bad Gateway", 502)
		return
	}
	defer conn.Close()
	if s.Config.MaxLifetime > 0 {
		lt := time.AfterFunc(time.Duration(s.Config.MaxLifetime)*time.Second, func() { conn.Close() })
		defer lt.Stop()
	}
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(200)
	http.NewResponseController(w).Flush()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ps := wire.NewPacketStream(ctx, pairRW{Reader: r.Body, Writer: flushWriter{w}}, func() { r.Body.Close() })
	defer ps.Close()
	var once sync.Once
	closeAll := func() { once.Do(func() { cancel(); conn.Close(); ps.Close() }) }
	defer closeAll()
	stop := context.AfterFunc(ctx, closeAll)
	defer stop()
	stopWrite := joinCancellation(ctx, func() { http.NewResponseController(w).SetWriteDeadline(time.Now()) })
	defer stopWrite()
	idle := time.Duration(s.Config.IdleTimeout) * time.Second
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	upLimit, downLimit := s.limiters(r.Context())
	go func() {
		for {
			b, e := ps.Receive(ctx)
			if e != nil {
				closeAll()
				return
			}
			lastActive.Store(time.Now().UnixNano())
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if p := permit(ctx); p != nil {
				if !p.Allowed() {
					closeAll()
					return
				}
				if charge(p, true, len(b)) != len(b) {
					closeAll()
					return
				}
			}
			if upLimit.Wait(ctx, len(b)) != nil {
				closeAll()
				return
			}
			if _, e = conn.Write(b); e != nil {
				closeAll()
				return
			}
			s.Uploaded.Add(int64(len(b)))
		}
	}()
	b := make([]byte, 65535)
	for {
		conn.SetReadDeadline(time.Now().Add(idle))
		n, e := conn.Read(b)
		if e != nil {
			if idle > 0 && ctx.Err() == nil && isNetTimeout(e) {
				if rem := idle - time.Since(time.Unix(0, lastActive.Load())); rem > 0 {
					continue
				}
			}
			return
		}
		lastActive.Store(time.Now().UnixNano())
		if p := permit(ctx); p != nil {
			if !p.Allowed() {
				return
			}
			if charge(p, false, n) != n {
				return
			}
		}
		if downLimit.Wait(ctx, n) != nil {
			return
		}
		if e = ps.Send(b[:n]); e != nil {
			return
		}
		s.Downloaded.Add(int64(n))
	}
}
func DefaultLookup(ctx context.Context, host string) ([]net.IP, error) {
	addrs, e := net.DefaultResolver.LookupIPAddr(ctx, host)
	var ips []net.IP
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, e
}
func DefaultLookupIPv4(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}
func LogError(e error) {
	if e != nil && !errors.Is(e, http.ErrServerClosed) {
		slog.Error("server stopped", "error", fmt.Sprint(e))
		os.Exit(1)
	}
}

type dnsCache struct {
	mu       sync.RWMutex
	entries  map[string]dnsCacheEntry
	inflight map[string]*dnsInflight
	ttl      time.Duration
	lookup   func(context.Context, string) ([]net.IP, error)
}
type dnsCacheEntry struct {
	ips     []net.IP
	expires time.Time
}
type dnsInflight struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

func (c *dnsCache) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	c.mu.RLock()
	if e, ok := c.entries[host]; ok && time.Now().Before(e.expires) {
		c.mu.RUnlock()
		return e.ips, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	if e, ok := c.entries[host]; ok && time.Now().Before(e.expires) {
		c.mu.Unlock()
		return e.ips, nil
	}
	if c.inflight == nil {
		c.inflight = map[string]*dnsInflight{}
	}
	if fl, ok := c.inflight[host]; ok {
		c.mu.Unlock()
		select {
		case <-fl.done:
			return fl.ips, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &dnsInflight{done: make(chan struct{})}
	c.inflight[host] = fl
	c.mu.Unlock()

	// Decouple shared lookup from a single caller's cancellation with a bounded timeout.
	lookupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	fn := c.lookup
	if fn == nil {
		fn = DefaultLookup
	}
	ips, err := fn(lookupCtx, host)
	cancel()
	fl.ips, fl.err = ips, err

	c.mu.Lock()
	delete(c.inflight, host)
	if err == nil {
		if len(c.entries) >= 4096 {
			now := time.Now()
			for k, v := range c.entries {
				if now.After(v.expires) {
					delete(c.entries, k)
				}
			}
			if len(c.entries) >= 4096 {
				for k := range c.entries {
					delete(c.entries, k)
					break
				}
			}
		}
		c.entries[host] = dnsCacheEntry{ips: ips, expires: time.Now().Add(c.ttl)}
	}
	c.mu.Unlock()
	close(fl.done)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return ips, err
}

// Limiter is a token bucket in bytes per second. One limiter may be shared by
// every stream of an account so that opening more connections gains no speed.
// The bounded burst stops idle time from accumulating unthrottled credit.
type Limiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func NewLimiter(bytesPerSecond int64) *Limiter {
	rate := float64(bytesPerSecond)
	burst := max(rate/4, 64<<10)
	return &Limiter{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (l *Limiter) Wait(ctx context.Context, n int) error {
	if l == nil || n <= 0 {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	l.tokens -= float64(n)
	delay := time.Duration(-l.tokens / l.rate * float64(time.Second))
	l.mu.Unlock()
	if delay <= 0 {
		return nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type throttledReader struct {
	r   io.Reader
	l   *Limiter
	ctx context.Context
}

func (r throttledReader) Read(b []byte) (int, error) {
	n, e := r.r.Read(b)
	if n > 0 {
		if we := r.l.Wait(r.ctx, n); we != nil && e == nil {
			e = we
		}
	}
	return n, e
}

// limiters returns the upload and download limiters for one stream. Managed
// accounts share theirs across streams; the server-wide limit is shared too.
func (s *Server) limiters(ctx context.Context) (up, down *Limiter) {
	if p := permit(ctx); p != nil {
		if lp, ok := p.(LimitedPermit); ok {
			up, down = lp.Limiter(true), lp.Limiter(false)
		} else if v := p.SpeedLimit(); v > 0 {
			up, down = NewLimiter(v), NewLimiter(v)
		}
		if up != nil || down != nil {
			return up, down
		}
	}
	return s.upLimit, s.downLimit
}

type countReader struct {
	r     io.Reader
	n     *atomic.Int64
	total *atomic.Int64
}

func (c countReader) Read(b []byte) (int, error) {
	n, e := c.r.Read(b)
	if n > 0 {
		c.n.Add(int64(n))
		if c.total != nil {
			c.total.Add(int64(n))
		}
	}
	return n, e
}

// outboundOrder applies the configured address-family policy. "ipv4" and
// "ipv6" drop the other family; the prefer modes keep both but try one first.
func outboundOrder(ips []net.IP, policy string) []net.IP {
	if policy == "" {
		return ips
	}
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	switch policy {
	case "ipv4":
		return v4
	case "ipv6":
		return v6
	case "prefer_ipv6":
		return append(v6, v4...)
	default:
		return append(v4, v6...)
	}
}

// dialTarget races the admitted addresses, starting the next one every 250ms
// (RFC 8305 style) or as soon as all started attempts failed. A blackholed
// IPv6 route therefore costs 250ms instead of the whole dial timeout.
func dialTarget(ctx context.Context, network string, ips []net.IP, port string) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	if len(ips) > 8 {
		ips = ips[:8]
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan dialResult, len(ips))
	started, failed := 0, 0
	var lastErr error
	next := time.NewTimer(0)
	defer next.Stop()
	for {
		select {
		case <-next.C:
			ip := ips[started]
			started++
			go func() {
				c, e := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if tcp, ok := c.(*net.TCPConn); ok {
					_ = tcp.SetNoDelay(true)
				}
				results <- dialResult{c, e}
			}()
			if started < len(ips) {
				next.Reset(120 * time.Millisecond)
			}
		case r := <-results:
			if r.e == nil {
				go closeLosers(results, started-failed-1)
				return r.c, nil
			}
			failed, lastErr = failed+1, r.e
			if failed == len(ips) {
				return nil, lastErr
			}
			if failed == started {
				next.Reset(0)
			}
		case <-ctx.Done():
			go closeLosers(results, started-failed)
			return nil, ctx.Err()
		}
	}
}

type dialResult struct {
	c net.Conn
	e error
}

// closeLosers closes connections that finished after another address won.
func closeLosers(results <-chan dialResult, pending int) {
	for ; pending > 0; pending-- {
		if r := <-results; r.c != nil {
			r.c.Close()
		}
	}
}
