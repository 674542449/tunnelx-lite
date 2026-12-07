package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
)

// Server 统筹五种独立端口协议（TXWarp、VLESS+REALITY、Hysteria 2、TUIC v5、AnyTLS）
// 并共享同一套 DNS 缓存、私网拦截、仅 IPv4 出站落地、整机总限速与实时流量统计。
type Server struct {
	Config         config.Server
	TargetAttempts atomic.Int64
	Active         atomic.Int64
	Uploaded       atomic.Int64
	Downloaded     atomic.Int64
	Resolver       func(context.Context, string) ([]net.IP, error)
	dns            *dnsCache
	accessLog      *slog.Logger
	serveCtxMu     sync.RWMutex
	serveCtx       context.Context
	upLimit        *Limiter
	downLimit      *Limiter

	addrMu     sync.RWMutex
	warpAddr   net.Addr
	vlessAddr  net.Addr
	hy2Addr    net.Addr
	tuicAddr   net.Addr
	anytlsAddr net.Addr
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
	if c.Hy2Listen != "" || c.TUICListen != "" || c.AnyTLSListen != "" {
		if _, e := c.LoadTLSCertificates(); e != nil {
			return nil, e
		}
	}
	s := &Server{Config: c}
	lookupFn := DefaultLookup
	if c.OutboundIP == "ipv4" {
		lookupFn = DefaultLookupIPv4
	}
	s.Resolver = lookupFn
	if c.DNSCacheTTL > 0 {
		s.dns = &dnsCache{
			ttl:      time.Duration(c.DNSCacheTTL) * time.Second,
			entries:  map[string]dnsCacheEntry{},
			inflight: map[string]*dnsInflight{},
			lookup:   lookupFn,
		}
		s.Resolver = s.dns.Lookup
	}
	if c.BandwidthLimit > 0 {
		s.upLimit, s.downLimit = NewLimiter(c.BandwidthLimit), NewLimiter(c.BandwidthLimit)
	}
	return s, nil
}

func (s *Server) WarpAddr() net.Addr   { s.addrMu.RLock(); defer s.addrMu.RUnlock(); return s.warpAddr }
func (s *Server) VLESSAddr() net.Addr  { s.addrMu.RLock(); defer s.addrMu.RUnlock(); return s.vlessAddr }
func (s *Server) Hy2Addr() net.Addr    { s.addrMu.RLock(); defer s.addrMu.RUnlock(); return s.hy2Addr }
func (s *Server) TUICAddr() net.Addr   { s.addrMu.RLock(); defer s.addrMu.RUnlock(); return s.tuicAddr }
func (s *Server) AnyTLSAddr() net.Addr { s.addrMu.RLock(); defer s.addrMu.RUnlock(); return s.anytlsAddr }

func (s *Server) openAccessLog() (*os.File, error) {
	if s.Config.AccessLog == "" {
		return nil, nil
	}
	f, e := os.OpenFile(s.Config.AccessLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return nil, fmt.Errorf("access log: %w", e)
	}
	s.accessLog = slog.New(slog.NewJSONHandler(f, nil))
	return f, nil
}

func (s *Server) sharedLimiter() *Limiter {
	if s.upLimit != nil {
		return s.upLimit
	}
	return s.downLimit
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
	if e != nil {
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

// Limiter 为全服共享令牌桶限速器（字节/秒）。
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

func (s *Server) limiters(_ context.Context) (up, down *Limiter) {
	return s.upLimit, s.downLimit
}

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

func closeLosers(results <-chan dialResult, pending int) {
	for ; pending > 0; pending-- {
		if r := <-results; r.c != nil {
			r.c.Close()
		}
	}
}
