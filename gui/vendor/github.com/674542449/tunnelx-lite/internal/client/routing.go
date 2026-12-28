package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"github.com/674542449/tunnelx-lite/internal/routing"
)

func (p *Proxy) route(ctx context.Context, target string) routing.Decision {
	d := routing.Decision{Address: target, Reason: "global_proxy"}
	if r := p.getRouter(); r != nil {
		d = r.Decide(ctx, target)
	} else if localTarget(target) {
		// The server refuses private targets, so LAN devices are only reachable directly.
		d = routing.Decision{Address: target, Direct: true, Reason: "local_network"}
	}
	route := "proxy"
	if d.Direct {
		route = "direct"
	}
	flowFrom(ctx).event("route_selected", map[string]any{"route": route, "rule": d.Reason})
	return d
}

func localTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	if routing.IsLocalDomain(host) {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && routing.IsLocalIP(a)
}

func (p *Proxy) directDialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if u := p.getUplink(); u.ifV4 != 0 || u.ifV6 != 0 {
		d.Control = uplinkControl(u.ifV4, u.ifV6)
	}
	return d
}

// DirectDialContext dials addr directly over the physical uplink interface
// (bypassing TUN capture routes when TUN is active).
func (p *Proxy) DirectDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return p.directDialer(6 * time.Second).DialContext(ctx, network, addr)
}

// RouteDecision evaluates the live router for target (host:port) without
// opening a network connection.
func (p *Proxy) RouteDecision(ctx context.Context, target string) routing.Decision {
	if r := p.getRouter(); r != nil {
		return r.Decide(ctx, target)
	}
	return routing.Decision{Address: target, Direct: localTarget(target), Reason: "global_proxy"}
}

// dialDirectContext dials a direct destination, optionally using encrypted
// domestic DoH (default AliDNS) for public CN domain names in non-TUN mode so
// ISP UDP/53 hijacking cannot redirect or break direct connections.
func (p *Proxy) dialDirectContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := p.directDialer(timeout)
	if p.getDNSConfig().Enabled {
		if host, port, err := net.SplitHostPort(addr); err == nil {
			if _, ipErr := netip.ParseAddr(host); ipErr != nil {
				r := p.getRouter()
				if !routing.IsLocalDomain(host) && (r == nil || !r.IsLocalOrPrivateDomain(host)) {
					if ips, lerr := p.LookupDomesticIPs(ctx, host); lerr == nil && len(ips) > 0 {
						var lastErr error
						for _, ip := range ips {
							c, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
							if derr == nil {
								return c, nil
							}
							lastErr = derr
						}
						if lastErr != nil && !p.TUN {
							// Fall back to system resolver if DoH IPs failed in non-TUN mode.
							if c, derr := dialer.DialContext(ctx, network, addr); derr == nil {
								return c, nil
							}
							return nil, lastErr
						}
						if lastErr != nil {
							return nil, lastErr
						}
					}
				}
			}
		}
	}
	return dialer.DialContext(ctx, network, addr)
}

func isIPv6LiteralTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().Is6()
}

func (p *Proxy) openTCP(ctx context.Context, target string) (*Tunnel, error) {
	return p.openTCPWithHint(ctx, target, target)
}

func (p *Proxy) openDirectTCP(ctx context.Context, dialAddr string) (*Tunnel, error) {
	c, e := p.dialDirectContext(ctx, "tcp", dialAddr, 10*time.Second)
	if e != nil {
		flowFrom(ctx).failure("direct_dial", e)
		return nil, e
	}
	tuneLocalTCP(c)
	stop := context.AfterFunc(p.ctx, func() { c.Close() })
	t := &Tunnel{Reader: c, Writer: c, close: func() error { stop(); return c.Close() }, closeWrite: func() error {
		if tcp, ok := c.(*net.TCPConn); ok {
			return tcp.CloseWrite()
		}
		return nil
	}, setDeadline: c.SetDeadline, transport: "direct"}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

// openTCPWithHint routes using routeTarget (which may be a sniffed SNI/HTTP
// hostname or reverse-DNS domain in TUN mode), dials original target directly
// when direct, and proxies routeTarget when proxied.
func (p *Proxy) openTCPWithHint(ctx context.Context, target, routeTarget string) (*Tunnel, error) {
	if p.TUN {
		if _, port, _ := net.SplitHostPort(target); port == "53" {
			return p.dnsTCP(ctx), nil
		}
	}
	if p.hasDirectProcesses() {
		owner, _ := ctx.Value(ownerKey{}).(diagnostics.Owner)
		if !p.isTUNForwarder(owner) {
			if rule, procName, ok := p.matchDirectOwner(owner); ok {
				flowFrom(ctx).event("route_selected", map[string]any{
					"route":        "direct",
					"rule":         "process_direct",
					"process":      procName,
					"process_rule": rule,
				})
				p.recordDirectPeer(target)
				return p.openDirectTCP(ctx, target)
			}
		}
	}
	d := p.route(ctx, routeTarget)
	if !d.Direct {
		p.recordProxyPeer(target)
		proxyTarget := target
		if routeTarget != "" && routeTarget != target {
			proxyTarget = routeTarget
		}
		if p.TUN && p.unsupportedIPv6(proxyTarget) {
			flowFrom(ctx).failure("tun_ipv6_unavailable", errTUNIPv6Unavailable)
			return nil, errTUNIPv6Unavailable
		}
		if !p.TUN && isIPv6LiteralTarget(proxyTarget) {
			// Bare IPv6 proxy connections check server reachability synchronously
			// before replying 200/0x00 so Happy Eyeballs falls back cleanly to IPv4.
			return p.Mux.OpenTCP(ctx, proxyTarget)
		}
		return p.Mux.OpenTCPFast(ctx, proxyTarget)
	}
	dialAddr := d.Address
	if p.TUN && target != "" {
		// In TUN mode, the app already resolved the literal destination IP; dial it
		// directly via the physical uplink interface without re-resolving through TUN.
		if h, _, err := net.SplitHostPort(target); err == nil {
			if _, err := netip.ParseAddr(h); err == nil {
				dialAddr = target
			}
		}
	}
	return p.openDirectTCP(ctx, dialAddr)
}

var errUDPDisabled = errors.New("当前协议不支持 UDP 转发")

func (p *Proxy) openUDP(ctx context.Context, target string) (PacketTransport, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || port == "" {
		return nil, errors.New("invalid udp target")
	}
	if p.TUN && port == "53" {
		return p.dnsUDP(ctx), nil
	}
	if p.hasDirectProcesses() {
		owner, _ := ctx.Value(ownerKey{}).(diagnostics.Owner)
		if !p.TUN {
			if rule, procName, ok := p.matchDirectOwner(owner); ok {
				flowFrom(ctx).event("route_selected", map[string]any{
					"route":        "direct",
					"rule":         "process_direct",
					"process":      procName,
					"process_rule": rule,
				})
				return p.dialDirectUDP(ctx, target)
			}
		} else if p.isTUNDirectUDPPeer(target) {
			flowFrom(ctx).event("route_selected", map[string]any{
				"route": "direct",
				"rule":  "process_direct_udp",
			})
			return p.dialDirectUDP(ctx, target)
		}
	}
	routeTarget := target
	if p.TUN {
		if ip, err := netip.ParseAddr(host); err == nil {
			if rev := p.lookupReverseDNS(ip); rev != "" {
				routeTarget = net.JoinHostPort(rev, port)
			}
		}
	}
	d := p.route(ctx, routeTarget)
	if d.Direct {
		dialAddr := d.Address
		if p.TUN {
			if _, err := netip.ParseAddr(host); err == nil {
				dialAddr = target
			}
		}
		return p.dialDirectUDP(ctx, dialAddr)
	}

	if !p.Mux.SupportsUDP() {
		flowFrom(ctx).failure("udp_disabled", errUDPDisabled)
		return nil, errUDPDisabled
	}

	proxyTarget := target
	if routeTarget != "" && routeTarget != target {
		proxyTarget = routeTarget
	}
	if (p.TUN && p.unsupportedIPv6(proxyTarget)) || (!p.TUN && isIPv6LiteralTarget(proxyTarget)) {
		flowFrom(ctx).failure("tun_ipv6_unavailable", errTUNIPv6Unavailable)
		return nil, errTUNIPv6Unavailable
	}
	return p.Mux.OpenUDP(ctx, proxyTarget)
}

func (p *Proxy) dialDirectUDP(ctx context.Context, addr string) (PacketTransport, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return nil, errors.New("invalid direct udp address")
	}
	dialAddr := addr
	if p.getDNSConfig().Enabled {
		if _, ipErr := netip.ParseAddr(host); ipErr != nil {
			r := p.getRouter()
			if !routing.IsLocalDomain(host) && (r == nil || !r.IsLocalOrPrivateDomain(host)) {
				if ips, lerr := p.LookupDomesticIPs(ctx, host); lerr == nil && len(ips) > 0 {
					chosen := ips[0]
					for _, cand := range ips {
						if cand.Is4() {
							chosen = cand
							break
						}
					}
					dialAddr = net.JoinHostPort(chosen.String(), port)
				}
			}
		}
	}
	c, err := p.directDialer(6*time.Second).DialContext(ctx, "udp", dialAddr)
	if err != nil {
		flowFrom(ctx).failure("direct_udp_dial", err)
		return nil, err
	}
	flowFrom(ctx).openedOn(&Tunnel{transport: "direct"})
	return &directUDPConn{Conn: c}, nil
}

type directUDPConn struct {
	net.Conn
}

var directUDPBufPool = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

func (d *directUDPConn) Send(b []byte) error {
	_ = d.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := d.Conn.Write(b)
	return err
}

func (d *directUDPConn) Receive(ctx context.Context) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = d.Conn.Close() })
	defer stop()
	bp := directUDPBufPool.Get().(*[]byte)
	buf := *bp
	defer directUDPBufPool.Put(bp)
	for {
		_ = d.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := d.Conn.Read(buf)
		if err == nil {
			return append([]byte(nil), buf[:n]...), nil
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
			continue
		}
		return nil, err
	}
}

var errTUNIPv6Unavailable = errors.New("节点 IPv6 出口不可用，使用 IPv4 连接")

func (p *Proxy) unsupportedIPv6(target string) bool {
	host, _, e := net.SplitHostPort(target)
	if e != nil || p.TUNIPv6.Load() {
		return false
	}
	a, e := netip.ParseAddr(host)
	return e == nil && a.Unmap().Is6()
}
