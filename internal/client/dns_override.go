package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSConfig controls split-horizon anti-pollution DNS override.
// Domestic upstreams resolve mainland CN domains directly over encrypted DoH
// (default: Alibaba Public DNS 223.5.5.5/223.6.6.6 + DNSPod 1.12.12.12) to
// avoid ISP UDP/53 hijacking while preserving fast domestic CDN IPs.
// Remote upstreams always travel inside the encrypted proxy tunnel.
type DNSConfig struct {
	Enabled  bool
	Domestic []string
	Remote   []string
}

var (
	DefaultDomesticDNS = []string{
		"https://223.5.5.5/dns-query",
		"https://223.6.6.6/dns-query",
		"https://1.12.12.12/dns-query",
	}
	DefaultRemoteDNS = []string{
		"1.1.1.1:53",
		"8.8.8.8:53",
		"https://1.1.1.1/dns-query",
		"https://8.8.8.8/dns-query",
	}
)

// wellKnownDoH maps popular DoH hostnames to literal bootstrap IPs so DoH
// works inside TUN mode without circular system DNS lookups.
var wellKnownDoH = map[string]struct {
	ips []string
	sni string
}{
	"dns.alidns.com":     {ips: []string{"223.5.5.5", "223.6.6.6"}, sni: "dns.alidns.com"},
	"223.5.5.5":          {ips: []string{"223.5.5.5"}, sni: "223.5.5.5"},
	"223.6.6.6":          {ips: []string{"223.6.6.6"}, sni: "223.6.6.6"},
	"doh.pub":            {ips: []string{"1.12.12.12", "120.53.53.53"}, sni: "doh.pub"},
	"sm2.doh.pub":        {ips: []string{"1.12.12.12", "120.53.53.53"}, sni: "sm2.doh.pub"},
	"1.12.12.12":         {ips: []string{"1.12.12.12"}, sni: "1.12.12.12"},
	"120.53.53.53":       {ips: []string{"120.53.53.53"}, sni: "120.53.53.53"},
	"doh.360.cn":         {ips: []string{"101.226.4.6", "218.30.118.6"}, sni: "doh.360.cn"},
	"cloudflare-dns.com": {ips: []string{"1.1.1.1", "1.0.0.1"}, sni: "cloudflare-dns.com"},
	"one.one.one.one":    {ips: []string{"1.1.1.1", "1.0.0.1"}, sni: "one.one.one.one"},
	"1.1.1.1":            {ips: []string{"1.1.1.1"}, sni: "cloudflare-dns.com"},
	"1.0.0.1":            {ips: []string{"1.0.0.1"}, sni: "cloudflare-dns.com"},
	"dns.google":         {ips: []string{"8.8.8.8", "8.8.4.4"}, sni: "dns.google"},
	"8.8.8.8":            {ips: []string{"8.8.8.8"}, sni: "dns.google"},
	"8.8.4.4":            {ips: []string{"8.8.4.4"}, sni: "dns.google"},
	"dns.quad9.net":      {ips: []string{"9.9.9.9", "149.112.112.112"}, sni: "dns.quad9.net"},
	"9.9.9.9":            {ips: []string{"9.9.9.9"}, sni: "dns.quad9.net"},
}

// ParseDNSUpstreams validates and normalizes a list of DoH URLs or IP[:port] servers.
func ParseDNSUpstreams(list []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(out) >= 8 {
			return nil, errors.New("最多配置 8 个 DNS 上游服务器")
		}
		norm, err := normalizeDNSUpstream(s)
		if err != nil {
			return nil, err
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func normalizeDNSUpstream(s string) (string, error) {
	if strings.HasPrefix(strings.ToLower(s), "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return "", errors.New("DoH 地址格式无效，请使用如 https://223.5.5.5/dns-query")
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		host := strings.ToLower(u.Hostname())
		if _, err := netip.ParseAddr(host); err != nil {
			if _, ok := wellKnownDoH[host]; !ok {
				// Allow other valid hostnames for non-TUN or fallback resolution,
				// while checking basic hostname characters.
				if strings.ContainsAny(host, " /\\:@?#\r\n\t*") {
					return "", errors.New("DoH 域名格式无效：" + s)
				}
			}
		}
		return u.String(), nil
	}
	if strings.Contains(s, "://") {
		return "", errors.New("仅支持 https:// (DoH) 或纯 IP[:端口] 格式的 DNS 服务器")
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return net.JoinHostPort(addr.Unmap().String(), "53"), nil
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", errors.New("DNS 服务器地址无效：" + s)
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return "", errors.New("明文 DNS 必须填写 IP 地址，或使用 https:// DoH 地址：" + s)
	}
	port, err := net.LookupPort("tcp", p)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("DNS 端口无效：" + s)
	}
	return net.JoinHostPort(addr.Unmap().String(), p), nil
}

func (p *Proxy) SetDNSConfig(cfg DNSConfig) {
	cp := DNSConfig{
		Enabled:  cfg.Enabled,
		Domestic: append([]string(nil), cfg.Domestic...),
		Remote:   append([]string(nil), cfg.Remote...),
	}
	p.dnsCfg.Store(&cp)
	p.FlushDNSCache()
}

func (p *Proxy) getDNSConfig() DNSConfig {
	if c := p.dnsCfg.Load(); c != nil {
		return *c
	}
	return DNSConfig{Enabled: true}
}

func (p *Proxy) domesticUpstreams() []string {
	cfg := p.getDNSConfig()
	if len(cfg.Domestic) > 0 {
		return cfg.Domestic
	}
	return DefaultDomesticDNS
}

func (p *Proxy) remoteUpstreams() []string {
	cfg := p.getDNSConfig()
	if len(cfg.Remote) > 0 {
		return cfg.Remote
	}
	return DefaultRemoteDNS
}

func (p *Proxy) directHTTPClient() *http.Client {
	p.directDoHMu.Lock()
	defer p.directDoHMu.Unlock()
	if p.directDoHClient != nil {
		return p.directDoHClient
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := p.directDialer(3 * time.Second)
			host, port, err := net.SplitHostPort(addr)
			if err == nil {
				if wk, ok := wellKnownDoH[strings.ToLower(host)]; ok && len(wk.ips) > 0 {
					var lastErr error
					for _, ip := range wk.ips {
						c, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
						if derr == nil {
							return c, nil
						}
						lastErr = derr
					}
					return nil, lastErr
				}
				if _, ipErr := netip.ParseAddr(host); ipErr != nil && p.TUN {
					// 自定义非内置 DoH 域名在 TUN 模式下先经物理网卡 UDP DNS 引导解析，避免 DnsQuery_W 回调 NRPT 死锁。
					if ips := p.bootstrapHostUDP(ctx, host); len(ips) > 0 {
						var lastErr error
						for _, ip := range ips {
							c, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
							if derr == nil {
								return c, nil
							}
							lastErr = derr
						}
						return nil, lastErr
					}
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	p.directDoHClient = &http.Client{Transport: tr}
	return p.directDoHClient
}

func (p *Proxy) resetDirectDoHClient() {
	p.directDoHMu.Lock()
	c := p.directDoHClient
	p.directDoHClient = nil
	p.directDoHMu.Unlock()
	if c != nil {
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func (p *Proxy) queryDirectDoH(ctx context.Context, rawURL string, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, err := p.directHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("domestic DoH status")
	}
	if !strings.EqualFold(strings.TrimSpace(strings.Split(res.Header.Get("Content-Type"), ";")[0]), "application/dns-message") {
		return nil, errors.New("invalid domestic DoH media type")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if len(data) >= 65536 {
		return nil, errors.New("domestic DoH response too large")
	}
	return data, err
}

func (p *Proxy) bootstrapHostUDP(ctx context.Context, host string) []netip.Addr {
	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x5459, RecursionDesired: true})
	b.StartQuestions()
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if b.Question(q) != nil {
		return nil
	}
	query, err := b.Finish()
	if err != nil {
		return nil
	}
	h := dnsmessage.Header{ID: 0x5459, RecursionDesired: true}
	servers := append([]string(nil), p.getUplink().dnsServers...)
	servers = append(servers, "223.5.5.5", "119.29.29.29")
	ans := p.tryPlainDNSList(ctx, h, q, query, servers)
	if len(ans) == 0 {
		return nil
	}
	return extractAnswerIPs(ans)
}

func (p *Proxy) queryRemoteUpstream(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	if strings.HasPrefix(strings.ToLower(upstream), "https://") {
		u, err := url.Parse(upstream)
		if err != nil {
			return nil, err
		}
		host := strings.ToLower(u.Hostname())
		path := u.RequestURI()
		if path == "" {
			path = "/dns-query"
		}
		if wk, ok := wellKnownDoH[host]; ok && len(wk.ips) > 0 {
			var lastErr error
			for _, ip := range wk.ips {
				ans, qerr := p.tunnelHTTPS(ctx, ip, wk.sni, path, query)
				if qerr == nil {
					return ans, nil
				}
				lastErr = qerr
			}
			return nil, lastErr
		}
		return p.tunnelHTTPS(ctx, host, host, path, query)
	}
	return p.queryDNS(ctx, upstream, query)
}

// LookupDomesticIPs resolves host via the configured encrypted domestic DoH
// upstreams (default: AliDNS 223.5.5.5 / 223.6.6.6 + DNSPod 1.12.12.12).
// Used by Bypass CN Router.Lookup and non-TUN direct dials to defeat ISP UDP/53 hijacking.
func (p *Proxy) LookupDomesticIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x5458, RecursionDesired: true})
	b.StartQuestions()
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if err = b.Question(q); err != nil {
		return nil, err
	}
	query, err := b.Finish()
	if err != nil {
		return nil, err
	}
	h := dnsmessage.Header{ID: 0x5458, RecursionDesired: true}
	ans := p.queryDomesticUpstreams(ctx, h, q, query)
	if len(ans) == 0 {
		if p.TUN {
			if ips := p.bootstrapHostUDP(ctx, host); len(ips) > 0 {
				return ips, nil
			}
			return nil, errors.New("domestic DNS lookup failed in TUN mode")
		}
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	ips := extractAnswerIPs(ans)
	if len(ips) == 0 {
		return nil, errors.New("no DNS A records")
	}
	return ips, nil
}

func extractAnswerIPs(answer []byte) []netip.Addr {
	var msg dnsmessage.Message
	if msg.Unpack(answer) != nil || msg.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	var ips []netip.Addr
	for _, a := range msg.Answers {
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(body.AAAA).Unmap())
		}
	}
	return ips
}

// allAnswersAreCN reports whether a DNS response contains at least one valid IP
// and every returned IP is inside geoip:cn (used for TUN unknown-domain anti-pollution).
func (p *Proxy) allAnswersAreCN(answer []byte) bool {
	r := p.getRouter()
	if r == nil || r.Rules == nil {
		return false
	}
	ips := extractAnswerIPs(answer)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !r.Rules.MatchIP(ip) {
			return false
		}
	}
	return true
}

var fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")

func isUsableServerIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() &&
		!ip.IsUnspecified() &&
		!ip.IsLoopback() &&
		!ip.IsMulticast() &&
		!ip.IsLinkLocalUnicast() &&
		!fakeIPRange.Contains(ip)
}

func pickPreferredIP(ips []netip.Addr) (string, bool) {
	var firstV6 netip.Addr
	for _, raw := range ips {
		ip := raw.Unmap()
		if !isUsableServerIP(ip) {
			continue
		}
		if ip.Is4() {
			return ip.String(), true
		}
		if !firstV6.IsValid() {
			firstV6 = ip
		}
	}
	if firstV6.IsValid() {
		return firstV6.String(), true
	}
	return "", false
}

// ResolveServerHost 解析节点分享链接中的域名：字面量 IP 直接返回；域名优先通过内置加密 DoH（223.5.5.5 / 1.12.12.12）
// 防污染解析并自动过滤 127.0.0.1 / 0.0.0.0 / 198.18.0.0/15（Fake-IP）等污染结果，不可达时平滑回退系统 DNS。
func ResolveServerHost(ctx context.Context, host string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String(), nil
	}
	if strings.EqualFold(trimmed, "localhost") {
		addrs, err := net.DefaultResolver.LookupHost(ctx, trimmed)
		if err != nil || len(addrs) == 0 {
			return "", errors.New("failed to resolve localhost")
		}
		return addrs[0], nil
	}

	fqdn := strings.TrimSuffix(strings.ToLower(trimmed), ".") + "."
	if name, err := dnsmessage.NewName(fqdn); err == nil {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x545a, RecursionDesired: true})
		b.StartQuestions()
		q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		if b.Question(q) == nil {
			if query, qerr := b.Finish(); qerr == nil {
				dohProxy := &Proxy{}
				if uplink := DetectPhysicalUplink(); (uplink.ExternalTUN || uplink.OwnTUN) && (uplink.IfIndexV4 != 0 || uplink.IfIndexV6 != 0) {
					dohProxy.SetUplink(uplink.IfIndexV4, uplink.IfIndexV6, nil)
				}
				dohCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
				h := dnsmessage.Header{ID: 0x545a, RecursionDesired: true}
				ans := dohProxy.queryDomesticUpstreams(dohCtx, h, q, query)
				cancel()
				dohProxy.resetDirectDoHClient()
				if ipStr, ok := pickPreferredIP(extractAnswerIPs(ans)); ok {
					return ipStr, nil
				}
			}
		}
	}

	sysCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sysIPs, err := net.DefaultResolver.LookupNetIP(sysCtx, "ip", trimmed)
	if err == nil {
		if ipStr, ok := pickPreferredIP(sysIPs); ok {
			return ipStr, nil
		}
	}
	return "", errors.New("server host resolution failed")
}
