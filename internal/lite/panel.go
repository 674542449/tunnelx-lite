package lite

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"rsc.io/qr"
)

//go:embed web/*
var web embed.FS

const sessionCookie = "txl_session"

// detectIPs is replaced in tests to keep them offline.
var detectIPs = PublicIPs

type sessions struct {
	mu       sync.Mutex
	live     map[string]time.Time
	failures map[string][]time.Time
}

func newSessions() sessions {
	return sessions{live: map[string]time.Time{}, failures: map[string][]time.Time{}}
}

func (s *sessions) create() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := randomToken(32)
	s.live[t] = time.Now().Add(12 * time.Hour)
	return t
}

func (s *sessions) valid(t string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.live {
		if time.Now().After(exp) {
			delete(s.live, k)
		}
	}
	for k := range s.live {
		if subtle.ConstantTimeCompare([]byte(k), []byte(t)) == 1 {
			return true
		}
	}
	return false
}

func (s *sessions) keepOnly(t string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.live {
		if k != t {
			delete(s.live, k)
		}
	}
}

func (s *sessions) drop(t string) { s.mu.Lock(); delete(s.live, t); s.mu.Unlock() }

var loginSem = make(chan struct{}, 4)

func rateLimitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if pfx, err := addr.Prefix(64); err == nil {
			return pfx.Masked().Addr().String() + "/64"
		}
	}
	return addr.String()
}

// limited allows 5 failed logins per address (or IPv6 /64 prefix) per 10 minutes.
func (s *sessions) limited(ip string, failed bool) bool {
	key := rateLimitKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.failures) >= 4096 {
		for k, list := range s.failures {
			kept := list[:0]
			for _, t := range list {
				if now.Sub(t) < 10*time.Minute {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(s.failures, k)
			} else {
				s.failures[k] = kept
			}
		}
		if len(s.failures) >= 4096 {
			clear(s.failures)
		}
	}
	recent := s.failures[key][:0]
	for _, t := range s.failures[key] {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if failed {
		recent = append(recent, now)
	}
	if len(recent) == 0 {
		delete(s.failures, key)
	} else {
		s.failures[key] = recent
	}
	return len(recent) >= 5
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func (r *Runtime) config() Config { r.mu.Lock(); defer r.mu.Unlock(); return r.cfg }

func (r *Runtime) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c := r.config()
	if r.tryServeSubscription(w, req, c) {
		return
	}
	if req.TLS == nil {
		http.NotFound(w, req)
		return
	}
	prefix := "/" + c.PanelPath + "/"
	if req.URL.Path == strings.TrimSuffix(prefix, "/") {
		http.Redirect(w, req, prefix, http.StatusFound)
		return
	}
	if !strings.HasPrefix(req.URL.Path, prefix) {
		http.NotFound(w, req)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
	sub := strings.TrimPrefix(req.URL.Path, prefix)
	switch sub {
	case "", "app.js", "style.css":
		name := map[string]string{"": "index.html", "app.js": "app.js", "style.css": "style.css"}[sub]
		b, _ := web.ReadFile("web/" + name)
		h.Set("Content-Type", map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}[name])
		w.Write(b)
		return
	}
	if !strings.HasPrefix(sub, "api/") {
		http.NotFound(w, req)
		return
	}
	if req.Method == "POST" && req.Header.Get("X-TXL") != "1" {
		fail(w, 403, "请求来源无效")
		return
	}
	api := strings.TrimPrefix(sub, "api/")
	if api == "login" && req.Method == "POST" {
		r.login(w, req, prefix)
		return
	}
	cookie, e := req.Cookie(sessionCookie)
	if e != nil || !r.auth.valid(cookie.Value) {
		fail(w, 401, "请先登录")
		return
	}
	r.api(w, req, api, cookie.Value, prefix)
}

func clientIP(req *http.Request) string {
	host, _, e := net.SplitHostPort(req.RemoteAddr)
	if e != nil {
		return req.RemoteAddr
	}
	return host
}

func decode(w http.ResponseWriter, req *http.Request, v any) bool {
	d := json.NewDecoder(io.LimitReader(req.Body, 1<<16))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		fail(w, 400, "请求格式无效")
		return false
	}
	return true
}

func (r *Runtime) login(w http.ResponseWriter, req *http.Request, prefix string) {
	ip := clientIP(req)
	if r.auth.limited(ip, false) {
		fail(w, 429, "失败次数过多，请 10 分钟后再试")
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if !decode(w, req, &b) {
		return
	}
	select {
	case loginSem <- struct{}{}:
		defer func() { <-loginSem }()
	case <-req.Context().Done():
		return
	}
	if r.auth.limited(ip, false) {
		fail(w, 429, "失败次数过多，请 10 分钟后再试")
		return
	}
	if !CheckPassword(r.config().PanelHash, b.Password) {
		r.auth.limited(ip, true)
		log.Printf("面板登录失败：%s", ip)
		fail(w, 401, "密码错误")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: r.auth.create(), Path: prefix, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
	reply(w, 200, map[string]bool{"ok": true})
}

type settings struct {
	Name           string   `json:"name"`
	Hosts          []string `json:"hosts"`
	WarpEnabled    *bool    `json:"warp_enabled,omitempty"`
	Port           int      `json:"port"`
	RealityEnabled *bool    `json:"reality_enabled,omitempty"`
	VLESSPort      int      `json:"vless_port"`
	RealitySNI     *string  `json:"reality_sni,omitempty"`
	Hy2Enabled     *bool    `json:"hy2_enabled,omitempty"`
	Hy2Port        int      `json:"hy2_port"`
	Hy2Obfs        string   `json:"hy2_obfs,omitempty"`
	TUICEnabled    *bool    `json:"tuic_enabled,omitempty"`
	TUICPort       int      `json:"tuic_port"`
	AnyTLSEnabled  *bool    `json:"anytls_enabled,omitempty"`
	AnyTLSPort     int      `json:"anytls_port"`
	TLSSNI         *string  `json:"tls_sni,omitempty"`
	Inbound        string   `json:"inbound"`
	OutboundIP     string   `json:"outbound_ip"`
	BandwidthMbps  float64  `json:"bandwidth_mbps"`
}

func (r *Runtime) api(w http.ResponseWriter, req *http.Request, api, session, prefix string) {
	switch {
	case api == "status" && req.Method == "GET":
		c := r.config()
		t := r.Totals()
		ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
		v4, v6 := detectIPs(ctx)
		cancel()
		reply(w, 200, map[string]any{
			"version":         Version,
			"name":            c.Name,
			"uptime":          int64(time.Since(r.started).Seconds()),
			"active":          r.srv.Active.Load(),
			"uploaded":        t.Uploaded,
			"downloaded":      t.Downloaded,
			"port":            c.Port,
			"warp_enabled":    c.IsWarpEnabled(),
			"vless_enabled":   c.IsVLESSEnabled(),
			"reality_enabled": c.IsVLESSEnabled(),
			"vless_port":      c.VLESSPort,
			"reality_sni":     c.RealitySNI,
			"hy2_enabled":     c.IsHy2Enabled(),
			"hy2_port":        c.Hy2Port,
			"hy2_obfs":        c.Hy2Obfs,
			"tuic_enabled":    c.IsTUICEnabled(),
			"tuic_port":       c.TUICPort,
			"anytls_enabled":  c.IsAnyTLSEnabled(),
			"anytls_port":     c.AnyTLSPort,
			"tls_sni":         c.EffectiveTLSSNI(),
			"panel_port":      c.PanelPort,
			"inbound":         c.Inbound,
			"outbound_ip":     c.OutboundIP,
			"bandwidth_limit": c.BandwidthLimit,
			"ipv4":            v4,
			"ipv6":            v6,
			"system":          systemInfo(),
			"proxy_error":     r.ProxyError(),
		})
	case api == "links" && req.Method == "GET":
		reply(w, 200, r.links(req.Context()))
	case api == "subscriptions" && req.Method == "GET":
		reply(w, 200, r.subscriptions(req.Context()))
	case api == "qr" && req.Method == "GET":
		var targetURL string
		if subStr := req.URL.Query().Get("sub"); subStr != "" {
			subs := r.subscriptions(req.Context())
			i, e := strconv.Atoi(subStr)
			if e != nil || i < 0 || i >= len(subs) {
				http.NotFound(w, req)
				return
			}
			targetURL = subs[i].URL
		} else {
			links := r.links(req.Context())
			i, e := strconv.Atoi(req.URL.Query().Get("i"))
			if e != nil || i < 0 || i >= len(links) {
				http.NotFound(w, req)
				return
			}
			targetURL = links[i].URL
		}
		code, e := qr.Encode(targetURL, qr.M)
		if e != nil {
			fail(w, 500, "二维码生成失败")
			return
		}
		code.Scale = 6
		w.Header().Set("Content-Type", "image/png")
		w.Write(code.PNG())
	case api == "settings" && req.Method == "GET":
		c := r.config()
		rsni := c.RealitySNI
		tsni := c.EffectiveTLSSNI()
		reply(w, 200, settings{
			Name:           c.Name,
			Hosts:          append([]string{}, c.Hosts...),
			WarpEnabled:    boolPtr(c.IsWarpEnabled()),
			Port:           c.Port,
			RealityEnabled: boolPtr(c.IsVLESSEnabled()),
			VLESSPort:      c.VLESSPort,
			RealitySNI:     &rsni,
			Hy2Enabled:     boolPtr(c.IsHy2Enabled()),
			Hy2Port:        c.Hy2Port,
			Hy2Obfs:        c.Hy2Obfs,
			TUICEnabled:    boolPtr(c.IsTUICEnabled()),
			TUICPort:       c.TUICPort,
			AnyTLSEnabled:  boolPtr(c.IsAnyTLSEnabled()),
			AnyTLSPort:     c.AnyTLSPort,
			TLSSNI:         &tsni,
			Inbound:        c.Inbound,
			OutboundIP:     c.OutboundIP,
			BandwidthMbps:  float64(c.BandwidthLimit) / 125000,
		})
	case api == "settings" && req.Method == "POST":
		r.saveSettings(w, req)
	case api == "token/reset" && req.Method == "POST":
		r.update(w, func(c *Config) bool {
			c.Token = NewToken()
			if wpriv, _, err := warp.GenerateKeyPair(); err == nil {
				c.WarpPrivateKey = wpriv
			}
			c.RealityUUID = vless.GenerateUUID()
			if priv, _, err := vless.GenerateRealityKeyPair(); err == nil {
				c.RealityPrivateKey = priv
			}
			c.RealityShortID = vless.GenerateShortID()
			c.Hy2Password = randomToken(18)
			if c.Hy2Obfs == "salamander" {
				c.Hy2ObfsPassword = randomToken(18)
			} else {
				c.Hy2ObfsPassword = ""
			}
			c.TUICUUID = vless.GenerateUUID()
			c.TUICPassword = randomToken(18)
			c.AnyTLSPassword = randomToken(18)
			c.SubToken = randomToken(24)
			return true
		}, "全部 5 协议密钥与 Clash Verge 订阅令牌已重置，原有分享链接及订阅链接已失效")
	case api == "password" && req.Method == "POST":
		var b struct {
			Current string `json:"current"`
			New     string `json:"new"`
		}
		if !decode(w, req, &b) {
			return
		}
		select {
		case loginSem <- struct{}{}:
			defer func() { <-loginSem }()
		case <-req.Context().Done():
			return
		}
		if !CheckPassword(r.config().PanelHash, b.Current) {
			fail(w, 400, "当前密码错误")
			return
		}
		hash, e := HashPassword(b.New)
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
		if r.update(w, func(c *Config) bool { c.PanelHash = hash; return false }, "面板密码已修改") {
			r.auth.keepOnly(session)
		}
	case api == "traffic/reset" && req.Method == "POST":
		r.resetTraffic()
		reply(w, 200, map[string]any{"ok": true, "message": "流量统计已清零"})
	case api == "logs" && req.Method == "GET":
		reply(w, 200, r.logs.Lines())
	case api == "restart" && req.Method == "POST":
		reply(w, 200, map[string]any{"ok": true, "restart": true, "message": "服务正在重启"})
		r.scheduleRestart()
	case api == "logout" && req.Method == "POST":
		r.auth.drop(session)
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: prefix, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		reply(w, 200, map[string]bool{"ok": true})
	default:
		fail(w, 404, "接口不存在")
	}
}

func (r *Runtime) links(ctx context.Context) []ShareLink {
	c := r.config()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v4, v6 := detectIPs(ctx)
	return Links(c, r.id, v4, v6)
}

func (r *Runtime) subscriptions(ctx context.Context) []ClashSubLink {
	c := r.config()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v4, v6 := detectIPs(ctx)
	return ClashSubURLs(c, v4, v6)
}

func (r *Runtime) tryServeSubscription(w http.ResponseWriter, req *http.Request, c Config) bool {
	if !strings.HasPrefix(req.URL.Path, "/sub/") {
		return false
	}
	rest := strings.TrimPrefix(req.URL.Path, "/sub/")
	token, suffix, hasSlash := strings.Cut(rest, "/")
	if hasSlash && suffix != "clash" && suffix != "clash.yaml" {
		http.NotFound(w, req)
		return true
	}
	if c.SubToken == "" || len(token) != len(c.SubToken) || subtle.ConstantTimeCompare([]byte(token), []byte(c.SubToken)) != 1 {
		http.NotFound(w, req)
		return true
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, http.StatusMethodNotAllowed, "仅支持 GET/HEAD 请求")
		return true
	}
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	v4, v6 := detectIPs(ctx)
	if len(c.Hosts) == 0 && v4 == "" && v6 == "" && req.Host != "" {
		host := req.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() != nil && c.Inbound != "ipv6" {
				v4 = ip.String()
			} else if ip.To4() == nil && c.Inbound != "ipv4" {
				v6 = ip.String()
			}
		} else if host != "" {
			c.Hosts = []string{host}
		}
	}
	yamlText, _, err := ClashYAML(c, r.id, v4, v6)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return true
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/yaml; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="txlite.yaml"; filename*=UTF-8''`+url.PathEscape(c.Name+".yaml"))
	h.Set("Profile-Update-Interval", "24")
	w.WriteHeader(http.StatusOK)
	if req.Method != http.MethodHead {
		_, _ = io.WriteString(w, yamlText)
	}
	return true
}

func (r *Runtime) saveSettings(w http.ResponseWriter, req *http.Request) {
	var b settings
	if !decode(w, req, &b) {
		return
	}
	if math.IsNaN(b.BandwidthMbps) || b.BandwidthMbps < 0 || b.BandwidthMbps > 8589 {
		fail(w, 400, "带宽限速须介于 0–8589 Mbps 之间")
		return
	}
	old := r.config()

	warpOn := old.IsWarpEnabled()
	if b.WarpEnabled != nil {
		warpOn = *b.WarpEnabled
	}
	warpPort := old.Port
	if b.Port != 0 {
		warpPort = b.Port
	}

	vlessOn := old.IsVLESSEnabled()
	if b.RealityEnabled != nil {
		vlessOn = *b.RealityEnabled
	}
	vlessPort := old.VLESSPort
	if b.VLESSPort != 0 {
		vlessPort = b.VLESSPort
	}

	hy2On := old.IsHy2Enabled()
	if b.Hy2Enabled != nil {
		hy2On = *b.Hy2Enabled
	}
	hy2Port := old.Hy2Port
	if b.Hy2Port != 0 {
		hy2Port = b.Hy2Port
	}
	hy2Obfs := strings.ToLower(strings.TrimSpace(b.Hy2Obfs))
	if hy2Obfs != "" && hy2Obfs != "salamander" {
		fail(w, 400, "Hysteria 2 混淆仅支持关闭或 salamander")
		return
	}

	tuicOn := old.IsTUICEnabled()
	if b.TUICEnabled != nil {
		tuicOn = *b.TUICEnabled
	}
	tuicPort := old.TUICPort
	if b.TUICPort != 0 {
		tuicPort = b.TUICPort
	}

	anyOn := old.IsAnyTLSEnabled()
	if b.AnyTLSEnabled != nil {
		anyOn = *b.AnyTLSEnabled
	}
	anyPort := old.AnyTLSPort
	if b.AnyTLSPort != 0 {
		anyPort = b.AnyTLSPort
	}

	// 统计当前本进程已实际占用的端口集合（避免更换入站方式、互换协议端口或复用停用端口时被自占端口预检误报 EADDRINUSE）
	selfTCP := map[int]bool{}
	selfUDP := map[int]bool{}
	if r.srv != nil {
		if r.srv.WarpAddr() != nil && old.Port > 0 {
			selfTCP[old.Port] = true
		}
		if r.srv.VLESSAddr() != nil && old.VLESSPort > 0 {
			selfTCP[old.VLESSPort] = true
		}
		if r.srv.AnyTLSAddr() != nil && old.AnyTLSPort > 0 {
			selfTCP[old.AnyTLSPort] = true
		}
		if r.srv.Hy2Addr() != nil && old.Hy2Port > 0 {
			selfUDP[old.Hy2Port] = true
		}
		if r.srv.TUICAddr() != nil && old.TUICPort > 0 {
			selfUDP[old.TUICPort] = true
		}
	}

	// 内核监听可用性预检（仅对新增或改用外部未知端口先做绑定测试）
	tcpNet := map[string]string{"ipv4": "tcp4", "ipv6": "tcp6"}[b.Inbound]
	if tcpNet == "" {
		tcpNet = "tcp"
	}
	udpNet := map[string]string{"ipv4": "udp4", "ipv6": "udp6"}[b.Inbound]
	if udpNet == "" {
		udpNet = "udp"
	}

	checkTCP := func(label string, enabled bool, newPort, prevPort int, wasOn bool) bool {
		if !enabled || selfTCP[newPort] || (newPort == prevPort && wasOn && b.Inbound == old.Inbound) {
			return true
		}
		l, e := net.Listen(tcpNet, ":"+strconv.Itoa(newPort))
		if e != nil {
			fail(w, 400, label+" TCP 端口 "+strconv.Itoa(newPort)+" 已被占用或无权限监听")
			return false
		}
		_ = l.Close()
		return true
	}
	checkUDP := func(label string, enabled bool, newPort, prevPort int, wasOn bool) bool {
		if !enabled || selfUDP[newPort] || (newPort == prevPort && wasOn && b.Inbound == old.Inbound) {
			return true
		}
		pc, e := net.ListenPacket(udpNet, ":"+strconv.Itoa(newPort))
		if e != nil {
			fail(w, 400, label+" UDP 端口 "+strconv.Itoa(newPort)+" 已被占用或无权限监听")
			return false
		}
		_ = pc.Close()
		return true
	}

	if !checkTCP("TXWarp", warpOn, warpPort, old.Port, old.IsWarpEnabled()) ||
		!checkTCP("VLESS + REALITY", vlessOn, vlessPort, old.VLESSPort, old.IsVLESSEnabled()) ||
		!checkUDP("Hysteria 2", hy2On, hy2Port, old.Hy2Port, old.IsHy2Enabled()) ||
		!checkUDP("TUIC v5", tuicOn, tuicPort, old.TUICPort, old.IsTUICEnabled()) ||
		!checkTCP("AnyTLS", anyOn, anyPort, old.AnyTLSPort, old.IsAnyTLSEnabled()) {
		return
	}

	hosts := []string{}
	for _, h := range b.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if b.OutboundIP != "" && b.OutboundIP != "ipv4" {
		fail(w, 400, "出站连接策略仅支持 IPv4")
		return
	}
	b.OutboundIP = "ipv4"
	if b.Inbound == "ipv6" && b.Inbound != old.Inbound && len(hosts) == 0 {
		ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
		_, v6 := detectIPs(ctx)
		cancel()
		if v6 == "" {
			fail(w, 400, "未检测到可用的公网 IPv6 地址，无法设为仅限 IPv6 入站；若服务器具备公网 IPv6，请先在自定义分享地址中填写")
			return
		}
	}

	realitySNI := old.RealitySNI
	if b.RealitySNI != nil {
		if trimmed := strings.TrimSpace(*b.RealitySNI); trimmed != "" {
			norm, err := vless.NormalizeSNI(trimmed)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			realitySNI = norm
		} else {
			realitySNI = vless.DefaultRealitySNI
		}
	} else if vlessOn && realitySNI == "" {
		realitySNI = vless.DefaultRealitySNI
	}

	tlsSNI := old.EffectiveTLSSNI()
	if b.TLSSNI != nil {
		if trimmed := strings.TrimSpace(*b.TLSSNI); trimmed != "" {
			norm, err := vless.NormalizeSNI(trimmed)
			if err != nil {
				fail(w, 400, "TLS 证书伪装域名无效："+err.Error())
				return
			}
			tlsSNI = norm
		} else {
			tlsSNI = DefaultTLSSNI
		}
	}

	limit := int64(math.Round(b.BandwidthMbps * 125000))
	portsChanged := old.Port != warpPort || old.VLESSPort != vlessPort || old.Hy2Port != hy2Port || old.TUICPort != tuicPort || old.AnyTLSPort != anyPort ||
		old.IsWarpEnabled() != warpOn || old.IsVLESSEnabled() != vlessOn || old.IsHy2Enabled() != hy2On || old.IsTUICEnabled() != tuicOn || old.IsAnyTLSEnabled() != anyOn
	msg := "设置已保存"
	if portsChanged {
		msg = "设置已保存（本机防火墙将在重启时自动放行新端口；若使用云服务器安全组，请同步放行相应 TCP / UDP 端口）"
	}

	needReissue := tlsSNI != old.EffectiveTLSSNI()
	r.updateWithPrepare(w, func(c *Config) bool {
		restart := portsChanged || c.Inbound != b.Inbound || c.OutboundIP != b.OutboundIP || c.BandwidthLimit != limit ||
			c.RealitySNI != realitySNI || c.Hy2Obfs != hy2Obfs || needReissue
		c.Name, c.Hosts, c.Inbound, c.OutboundIP, c.BandwidthLimit = b.Name, hosts, b.Inbound, "ipv4", limit
		c.WarpEnabled, c.Port = boolPtr(warpOn), warpPort
		c.RealityEnabled, c.VLESSPort, c.RealitySNI = boolPtr(vlessOn), vlessPort, realitySNI
		c.Hy2Enabled, c.Hy2Port, c.Hy2Obfs = boolPtr(hy2On), hy2Port, hy2Obfs
		if hy2Obfs == "salamander" && strings.TrimSpace(c.Hy2ObfsPassword) == "" {
			c.Hy2ObfsPassword = randomToken(18)
		}
		c.TUICEnabled, c.TUICPort = boolPtr(tuicOn), tuicPort
		c.AnyTLSEnabled, c.AnyTLSPort = boolPtr(anyOn), anyPort
		c.TLSSNI = tlsSNI
		return restart
	}, func() error {
		if !needReissue {
			return nil
		}
		if err := IssueSelfSignedCert(r.Dir, tlsSNI); err != nil {
			return errors.New("重新签发自签名证书失败：" + err.Error())
		}
		newID, err := LoadIdentity(r.Dir)
		if err != nil {
			return err
		}
		r.id = newID
		return nil
	}, msg)
}

func (r *Runtime) update(w http.ResponseWriter, change func(*Config) bool, message string) bool {
	return r.updateWithPrepare(w, change, nil, message)
}

// updateWithPrepare 先校验配置合法性，再执行证书重签等落盘前准备，最后写入配置，防止校验失败造成证书撕裂。
func (r *Runtime) updateWithPrepare(w http.ResponseWriter, change func(*Config) bool, beforeSave func() error, message string) bool {
	r.mu.Lock()
	next := r.cfg
	next.Hosts = append([]string(nil), r.cfg.Hosts...)
	restart := change(&next)
	e := next.Validate()
	if e == nil && beforeSave != nil {
		e = beforeSave()
	}
	if e == nil {
		e = Save(r.Dir, next)
	}
	if e == nil {
		r.cfg = next
	}
	r.mu.Unlock()
	if e != nil {
		fail(w, 400, e.Error())
		return false
	}
	log.Print(message)
	if restart {
		message += "，服务将在 2 秒内重启生效"
	}
	reply(w, 200, map[string]any{"ok": true, "restart": restart, "message": message})
	if restart {
		r.scheduleRestart()
	}
	return true
}

func (r *Runtime) scheduleRestart() {
	go func() {
		time.Sleep(800 * time.Millisecond)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.Restart()
	}()
}
