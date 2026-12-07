package lite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/vless"
)

func panelFixture(t *testing.T) (*Runtime, *httptest.Server, *http.Client, string, string) {
	detectIPs = func(context.Context) (string, string) { return "203.0.113.5", "2001:db8::5" }
	d := Dir(t.TempDir())
	c, password, err := Init(d, "测试服务器", InitPorts{
		WarpPort:   18441,
		VLESSPort:  18442,
		Hy2Port:    18443,
		TUICPort:   18444,
		AnyTLSPort: 18445,
		PanelPort:  18446,
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	r.Restart = func() {}
	s := httptest.NewTLSServer(r)
	t.Cleanup(s.Close)
	jar, _ := cookiejar.New(nil)
	cl := s.Client()
	cl.Jar = jar
	return r, s, cl, s.URL + "/" + c.PanelPath + "/", password
}

func call(t *testing.T, cl *http.Client, method, url string, body any, status int) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, url, &buf)
	if method == "POST" {
		req.Header.Set("X-TXL", "1")
	}
	res, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		t.Fatalf("%s %s: status %d, want %d", method, url, res.StatusCode, status)
	}
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return out
}

func TestPanelLoginSettingsAndKeyReset(t *testing.T) {
	r, s, cl, base, password := panelFixture(t)
	res, _ := cl.Get(s.URL + "/")
	if res.StatusCode != 404 {
		t.Fatal("panel path is discoverable at /")
	}
	call(t, cl, "GET", base+"api/status", nil, 401)
	req, _ := http.NewRequest("POST", base+"api/login", strings.NewReader(`{"password":"`+password+`"}`))
	if res, _ := cl.Do(req); res.StatusCode != 403 {
		t.Fatal("POST without the panel header was accepted")
	}
	for i := 0; i < 5; i++ {
		call(t, cl, "POST", base+"api/login", map[string]string{"password": "wrong-password"}, 401)
	}
	call(t, cl, "POST", base+"api/login", map[string]string{"password": password}, 429)
	r.auth.failures = map[string][]time.Time{}
	call(t, cl, "POST", base+"api/login", map[string]string{"password": password}, 200)

	status := call(t, cl, "GET", base+"api/status", nil, 200)
	if status["name"] != "测试服务器" || status["ipv6"] != "2001:db8::5" || status["warp_enabled"] != true || status["vless_enabled"] != true || status["hy2_enabled"] != true || status["tuic_enabled"] != true || status["anytls_enabled"] != true {
		t.Fatal("status incomplete", status)
	}

	var links []ShareLink
	res, _ = cl.Get(base + "api/links")
	json.NewDecoder(res.Body).Decode(&links)
	res.Body.Close()
	// 5 个协议 * IPv4/IPv6 = 10 条链接，且全部不含 txlite://
	if len(links) != 10 {
		t.Fatalf("expected 10 share links across 5 protocols x 2 IP families, got %d: %+v", len(links), links)
	}
	for _, l := range links {
		if l.Protocol == "txlite" || strings.HasPrefix(l.URL, "txlite://") {
			t.Fatalf("removed txlite:// appeared in share links: %+v", l)
		}
	}
	oldWarp, err := share.Parse(links[0].URL)
	if err != nil || oldWarp.Host != "203.0.113.5" || oldWarp.Port != 18441 || !oldWarp.IsWarp() || oldWarp.WarpPublicKey == "" {
		t.Fatal("TXWarp link invalid", links[0].URL, err)
	}
	oldVless, err := url.Parse(links[2].URL)
	if err != nil || oldVless.Scheme != "vless" || oldVless.Host != "203.0.113.5:18442" {
		t.Fatal("VLESS/REALITY link invalid", links[2].URL, err)
	}
	oldHy2, err := share.Parse(links[4].URL)
	if err != nil || !oldHy2.IsHy2() || oldHy2.Port != 18443 || len(oldHy2.CertPin) != 64 {
		t.Fatal("Hysteria 2 link invalid", links[4].URL, err)
	}
	oldTUIC, err := share.Parse(links[6].URL)
	if err != nil || !oldTUIC.IsTUIC() || oldTUIC.Port != 18444 || len(oldTUIC.CertPin) != 64 {
		t.Fatal("TUIC v5 link invalid", links[6].URL, err)
	}
	oldAny, err := share.Parse(links[8].URL)
	if err != nil || !oldAny.IsAnyTLS() || oldAny.Port != 18445 || len(oldAny.CertPin) != 64 {
		t.Fatal("AnyTLS link invalid", links[8].URL, err)
	}
	if res, _ := cl.Get(base + "api/qr?i=2"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
		t.Fatal("QR code for vless:// unavailable")
	}

	// 端口冲突必须被拦截
	call(t, cl, "POST", base+"api/settings", map[string]any{"name": "冲突", "port": 18441, "vless_port": 18441, "hy2_port": 18443, "tuic_port": 18444, "anytls_port": 18445, "outbound_ip": "ipv4", "bandwidth_mbps": 0, "hosts": []string{}}, 400)
	call(t, cl, "POST", base+"api/settings", map[string]any{"name": "bad#name", "port": 18441, "outbound_ip": "ipv4", "bandwidth_mbps": 0, "hosts": []string{}}, 400)
	call(t, cl, "POST", base+"api/settings", map[string]any{"name": "新名称", "port": 18441, "outbound_ip": "prefer_ipv6", "bandwidth_mbps": 10, "hosts": []string{"vpn.example.com"}}, 400)
	call(t, cl, "POST", base+"api/settings", map[string]any{"name": "新名称", "port": 18441, "reality_sni": "1.1.1.1", "outbound_ip": "ipv4", "bandwidth_mbps": 10, "hosts": []string{"vpn.example.com"}}, 400)

	out := call(t, cl, "POST", base+"api/settings", map[string]any{
		"name":            "新名称",
		"warp_enabled":    true,
		"port":            18441,
		"reality_enabled": true,
		"vless_port":      18442,
		"reality_sni":     "https://updates.cdn-apple.com/",
		"hy2_enabled":     true,
		"hy2_port":        18443,
		"hy2_obfs":        "salamander",
		"tuic_enabled":    true,
		"tuic_port":       18444,
		"anytls_enabled":  true,
		"anytls_port":     18445,
		"tls_sni":         "example.org",
		"outbound_ip":     "ipv4",
		"bandwidth_mbps":  10,
		"hosts":           []string{"vpn.example.com"},
	}, 200)
	if out["restart"] != true {
		t.Fatal("settings changes must restart the proxy")
	}
	saved, _ := Load(r.Dir)
	if saved.OutboundIP != "ipv4" || saved.BandwidthLimit != 1250000 || saved.Hosts[0] != "vpn.example.com" || saved.RealitySNI != "updates.cdn-apple.com" || saved.Hy2Obfs != "salamander" || saved.EffectiveTLSSNI() != "example.org" {
		t.Fatal("settings not persisted correctly", saved)
	}

	call(t, cl, "POST", base+"api/token/reset", map[string]any{}, 200)
	res, _ = cl.Get(base + "api/links")
	links = nil
	json.NewDecoder(res.Body).Decode(&links)
	res.Body.Close()
	if len(links) != 5 {
		t.Fatal("expected 5 custom-host links (TXWarp/VLESS/Hy2/TUIC/AnyTLS)", links)
	}
	freshWarp, _ := share.Parse(links[0].URL)
	freshHy2, _ := share.Parse(links[2].URL)
	freshTUIC, _ := share.Parse(links[3].URL)
	freshAny, _ := share.Parse(links[4].URL)
	if freshWarp.Token == oldWarp.Token || freshHy2.Token == oldHy2.Token || freshTUIC.UUID == oldTUIC.UUID || freshAny.Token == oldAny.Token || freshHy2.ServerName != "example.org" {
		t.Fatal("key reset or TLS SNI update not reflected across all 5 protocols", links)
	}

	// 停用 VLESS 与 AnyTLS 后，仅输出启用协议链接
	disableOut := call(t, cl, "POST", base+"api/settings", map[string]any{
		"name":            "新名称",
		"warp_enabled":    true,
		"port":            18441,
		"reality_enabled": false,
		"vless_port":      18442,
		"hy2_enabled":     true,
		"hy2_port":        18443,
		"tuic_enabled":    true,
		"tuic_port":       18444,
		"anytls_enabled":  false,
		"anytls_port":     18445,
		"outbound_ip":     "ipv4",
		"bandwidth_mbps":  10,
		"hosts":           []string{"vpn.example.com"},
	}, 200)
	if disableOut["restart"] != true {
		t.Fatal("toggling protocol must restart the proxy")
	}
	res, _ = cl.Get(base + "api/links")
	links = nil
	json.NewDecoder(res.Body).Decode(&links)
	res.Body.Close()
	if len(links) != 3 {
		t.Fatalf("expected 3 enabled protocol links, got %d: %+v", len(links), links)
	}

	call(t, cl, "POST", base+"api/password", map[string]string{"current": "wrong-password", "new": "another-password"}, 400)
	call(t, cl, "POST", base+"api/password", map[string]string{"current": password, "new": "another-password"}, 200)
	if c, _ := Load(r.Dir); !CheckPassword(c.PanelHash, "another-password") {
		t.Fatal("password not changed")
	}
	call(t, cl, "POST", base+"api/logout", map[string]any{}, 200)
	call(t, cl, "GET", base+"api/status", nil, 401)
}

func TestLegacyUpgradeAutoProvisionsAllFiveProtocolsAndCleansECH(t *testing.T) {
	detectIPs = func(context.Context) (string, string) { return "203.0.113.5", "" }
	d := Dir(t.TempDir())
	c, _, err := Init(d, "旧版节点", InitPorts{
		WarpPort:   18541,
		VLESSPort:  18542,
		Hy2Port:    18543,
		TUICPort:   18544,
		AnyTLSPort: 18545,
		PanelPort:  18546,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 模拟 v0.8.6 遗留配置（仅有 Warp + REALITY 且无 Hy2/TUIC/AnyTLS 独立端口）
	c.InnerName = "internal-old.arpa"
	c.PublicName = "cloudflare-ech.com"
	c.VLESSPort = 0
	c.Hy2Enabled = nil
	c.Hy2Port = 0
	c.Hy2Password = ""
	c.TUICEnabled = nil
	c.TUICPort = 0
	c.TUICUUID = ""
	c.TUICPassword = ""
	c.AnyTLSEnabled = nil
	c.AnyTLSPort = 0
	c.AnyTLSPassword = ""
	c.TLSSNI = ""
	if err := writeFile(d.path("ech.json"), []byte(`{"config":"AQ=="}`)); err != nil {
		t.Fatal(err)
	}
	if b, err := json.MarshalIndent(c, "", "  "); err != nil {
		t.Fatal(err)
	} else if err := writeFile(d.Config(), b); err != nil {
		t.Fatal(err)
	}
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	got := r.config()
	if got.VLESSPort == 0 || got.Hy2Port == 0 || got.TUICPort == 0 || got.AnyTLSPort == 0 ||
		got.Hy2Password == "" || got.TUICUUID == "" || got.TUICPassword == "" || got.AnyTLSPassword == "" ||
		got.EffectiveTLSSNI() != DefaultTLSSNI || got.InnerName != "" || got.RealitySNI != vless.DefaultRealitySNI {
		t.Fatalf("Open() did not auto-provision 5-protocol independent ports & credentials: %+v", got)
	}
	seen := map[int]bool{}
	for _, p := range []int{got.Port, got.VLESSPort, got.Hy2Port, got.TUICPort, got.AnyTLSPort, got.PanelPort} {
		if p == 0 || seen[p] {
			t.Fatalf("duplicate or zero port after migration: %d in %+v", p, got)
		}
		seen[p] = true
	}
}

func TestPanelInboundSwitchSwapAndAtomicTLSReissue(t *testing.T) {
	detectIPs = func(context.Context) (string, string) { return "203.0.113.5", "" }
	d := Dir(t.TempDir())
	c, password, err := Init(d, "热重装校验", InitPorts{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	r.Restart = func() {}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErr := make(chan error, 1)
	go func() { srvErr <- r.srv.Serve(ctx) }()
	defer func() {
		cancel()
		<-srvErr
	}()

	// 等待 5 协议监听器就绪
	deadline := time.Now().Add(3 * time.Second)
	for r.srv.WarpAddr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	s := httptest.NewTLSServer(r)
	defer s.Close()
	jar, _ := cookiejar.New(nil)
	cl := s.Client()
	cl.Jar = jar
	base := s.URL + "/" + c.PanelPath + "/"
	call(t, cl, "POST", base+"api/login", map[string]string{"password": password}, 200)

	origCert, _ := os.ReadFile(d.Cert())
	origPin := r.id.CertPinHex

	// 1. 修改 tls_sni 同时传入非法名称触发 400：必须保持原证书与内存指纹完好无损
	call(t, cl, "POST", base+"api/settings", map[string]any{
		"name":            "bad#name",
		"warp_enabled":    true,
		"port":            c.Port,
		"reality_enabled": true,
		"vless_port":      c.VLESSPort,
		"hy2_enabled":     true,
		"hy2_port":        c.Hy2Port,
		"tuic_enabled":    true,
		"tuic_port":       c.TUICPort,
		"anytls_enabled":  true,
		"anytls_port":     c.AnyTLSPort,
		"tls_sni":         "tampered.example.com",
		"inbound":         "ipv4",
		"outbound_ip":     "ipv4",
		"bandwidth_mbps":  0,
	}, 400)
	afterFailCert, _ := os.ReadFile(d.Cert())
	if !bytes.Equal(origCert, afterFailCert) || r.id.CertPinHex != origPin {
		t.Fatal("failed validation modified cert.pem or CertPinHex")
	}

	// 2. 运行中切换 inbound 为 ipv4、互换 TXWarp/AnyTLS 端口，并停用 VLESS 同时将原 vless_port 复用给 AnyTLS：不得误报自占 EADDRINUSE
	call(t, cl, "POST", base+"api/settings", map[string]any{
		"name":            "热切换成功",
		"warp_enabled":    true,
		"port":            c.AnyTLSPort,
		"reality_enabled": false,
		"vless_port":      c.VLESSPort,
		"hy2_enabled":     true,
		"hy2_port":        c.Hy2Port,
		"tuic_enabled":    true,
		"tuic_port":       c.TUICPort,
		"anytls_enabled":  true,
		"anytls_port":     c.VLESSPort,
		"tls_sni":         "bing.com",
		"inbound":         "ipv4",
		"outbound_ip":     "ipv4",
		"bandwidth_mbps":  0,
	}, 200)
}
