package lite

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

type ShareLink struct {
	Label    string `json:"label"`
	Protocol string `json:"protocol"` // "txwarp"、"vless"、"hysteria2"、"tuic" 或 "anytls"
	Host     string `json:"host"`
	URL      string `json:"url"`
}

type hostEntry struct {
	label string
	host  string
}

func shareHosts(c Config, v4, v6 string) []hostEntry {
	var hosts []hostEntry
	if len(c.Hosts) > 0 {
		for _, h := range c.Hosts {
			hosts = append(hosts, hostEntry{"自定义 · " + h, h})
		}
		return hosts
	}
	if v4 != "" && c.Inbound != "ipv6" {
		hosts = append(hosts, hostEntry{"IPv4", v4})
	}
	if v6 != "" && c.Inbound != "ipv4" {
		hosts = append(hosts, hostEntry{"IPv6", v6})
	}
	return hosts
}

func formatNodeName(base, hLabel, protoSuffix string, hostCount int, customHosts bool) string {
	if hostCount > 1 && !customHosts {
		return base + " " + hLabel + " " + protoSuffix
	}
	return base + " " + protoSuffix
}

// Links 为每个已启用协议与公网出口（或自定义域名）生成标准兼容分享链接。
func Links(c Config, id Identity, v4, v6 string) []ShareLink {
	hosts := shareHosts(c, v4, v6)
	out := []ShareLink{}
	nodeName := func(base, hLabel, protoSuffix string) string {
		return formatNodeName(base, hLabel, protoSuffix, len(hosts), len(c.Hosts) > 0)
	}

	// 1. TXWarp（独立 TCP 端口）
	if c.IsWarpEnabled() {
		if warpPub, err := warp.PublicKeyFromPrivate(c.WarpPrivateKey); err == nil && warpPub != "" {
			var realityPub string
			if c.RealityPrivateKey != "" && c.RealitySNI != "" {
				realityPub, _ = vless.RealityPublicKey(c.RealityPrivateKey)
			}
			for _, h := range hosts {
				l := share.Link{
					Protocol:      share.WarpScheme,
					Name:          nodeName(c.Name, h.label, "TXWarp"),
					Host:          h.host,
					Port:          c.Port,
					Token:         c.Token,
					WarpPublicKey: warpPub,
				}
				label := h.label + " · TXWarp（TCP）"
				if realityPub != "" && c.RealitySNI != "" {
					l.ServerName = c.RealitySNI
					l.RealityPublicKey = realityPub
					l.RealityShortID = c.RealityShortID
					l.RealityFingerprint = "chrome"
					label = h.label + " · TXWarp + REALITY（TCP）"
				}
				out = append(out, ShareLink{Label: label, Protocol: share.WarpScheme, Host: h.host, URL: l.String()})
			}
		}
	}

	// 2. VLESS + REALITY + Vision（独立 TCP 端口）
	if c.IsVLESSEnabled() {
		if pbk, err := vless.RealityPublicKey(c.RealityPrivateKey); err == nil && pbk != "" {
			for _, h := range hosts {
				l := share.Link{
					Protocol:           share.VLESSScheme,
					Name:               nodeName(c.Name, h.label, "VLESS"),
					Host:               h.host,
					Port:               c.VLESSPort,
					Token:              c.RealityUUID,
					RealityPublicKey:   pbk,
					RealityShortID:     c.RealityShortID,
					ServerName:         c.RealitySNI,
					RealityFingerprint: "chrome",
					VLESSFlow:          vless.FlowVision,
				}
				out = append(out, ShareLink{Label: h.label + " · VLESS + REALITY（TCP）", Protocol: share.VLESSScheme, Host: h.host, URL: l.String()})
			}
		}
	}

	// 3. Hysteria 2（独立 UDP 端口）
	if c.IsHy2Enabled() {
		sni := c.EffectiveTLSSNI()
		for _, h := range hosts {
			l := share.Link{
				Protocol:     share.Hy2Scheme,
				Name:         nodeName(c.Name, h.label, "Hy2"),
				Host:         h.host,
				Port:         c.Hy2Port,
				Token:        c.Hy2Password,
				ServerName:   sni,
				CertPin:      id.CertPinHex,
				Insecure:     true,
				Obfs:         c.Hy2Obfs,
				ObfsPassword: c.Hy2ObfsPassword,
			}
			out = append(out, ShareLink{Label: h.label + " · Hysteria 2（UDP）", Protocol: share.Hy2Scheme, Host: h.host, URL: l.String()})
		}
	}

	// 4. TUIC v5（独立 UDP 端口）
	if c.IsTUICEnabled() {
		sni := c.EffectiveTLSSNI()
		for _, h := range hosts {
			l := share.Link{
				Protocol:     share.TUICScheme,
				Name:         nodeName(c.Name, h.label, "TUIC"),
				Host:         h.host,
				Port:         c.TUICPort,
				UUID:         c.TUICUUID,
				Token:        c.TUICPassword,
				ServerName:   sni,
				ALPN:         "h3",
				UDPRelayMode: "native",
				CertPin:      id.CertPinHex,
				Insecure:     true,
			}
			out = append(out, ShareLink{Label: h.label + " · TUIC v5（UDP）", Protocol: share.TUICScheme, Host: h.host, URL: l.String()})
		}
	}

	// 5. AnyTLS（独立 TCP 端口）
	if c.IsAnyTLSEnabled() {
		sni := c.EffectiveTLSSNI()
		for _, h := range hosts {
			l := share.Link{
				Protocol:   share.AnyTLSScheme,
				Name:       nodeName(c.Name, h.label, "AnyTLS"),
				Host:       h.host,
				Port:       c.AnyTLSPort,
				Token:      c.AnyTLSPassword,
				ServerName: sni,
				CertPin:    id.CertPinHex,
				Insecure:   true,
			}
			out = append(out, ShareLink{Label: h.label + " · AnyTLS（TCP）", Protocol: share.AnyTLSScheme, Host: h.host, URL: l.String()})
		}
	}
	return out
}

var ipCache struct {
	sync.Mutex
	v4, v6  string
	checked time.Time
}

func PublicIPs(ctx context.Context) (v4, v6 string) {
	ipCache.Lock()
	ttl := 10 * time.Minute
	if ipCache.v4 == "" && ipCache.v6 == "" {
		ttl = 2 * time.Minute
	}
	if !ipCache.checked.IsZero() && time.Since(ipCache.checked) < ttl {
		v4, v6 = ipCache.v4, ipCache.v6
		ipCache.Unlock()
		return v4, v6
	}
	ipCache.Unlock()

	probeCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) > 2*time.Second && time.Until(dl) < 8*time.Second {
		cancel()
		probeCtx, cancel = context.WithTimeout(context.Background(), time.Until(dl))
	}
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4 = lookupIP(probeCtx, "tcp4", []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"})
	}()
	go func() {
		defer wg.Done()
		v6 = lookupIP(probeCtx, "tcp6", []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"})
	}()
	wg.Wait()
	if v4 == "" && v6 == "" {
		v4, v6 = interfaceIPs()
	}

	if v4 != "" || v6 != "" || ctx.Err() == nil {
		ipCache.Lock()
		ipCache.v4, ipCache.v6, ipCache.checked = v4, v6, time.Now()
		ipCache.Unlock()
	}
	return v4, v6
}

func lookupIP(ctx context.Context, network string, urls []string) string {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	c := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}}}
	defer c.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := make(chan string, len(urls))
	for _, u := range urls {
		go func() {
			req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
			res, e := c.Do(req)
			if e != nil {
				found <- ""
				return
			}
			b, _ := io.ReadAll(io.LimitReader(res.Body, 64))
			res.Body.Close()
			ip := net.ParseIP(strings.TrimSpace(string(b)))
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || (network == "tcp4") != (ip.To4() != nil) {
				found <- ""
				return
			}
			found <- ip.String()
		}()
	}
	for range urls {
		if ip := <-found; ip != "" {
			return ip
		}
	}
	return ""
}

func interfaceIPs() (v4, v6 string) {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || !n.IP.IsGlobalUnicast() || n.IP.IsPrivate() {
			continue
		}
		if n.IP.To4() != nil && v4 == "" {
			v4 = n.IP.String()
		} else if n.IP.To4() == nil && v6 == "" {
			v6 = n.IP.String()
		}
	}
	return
}
