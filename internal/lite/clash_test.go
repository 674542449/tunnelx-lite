package lite

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClashYAMLAndSubURLs(t *testing.T) {
	d := Dir(t.TempDir())
	c, _, err := Init(d, `香港"特区:01`, InitPorts{
		WarpPort:   19441,
		VLESSPort:  19442,
		Hy2Port:    19443,
		TUICPort:   19444,
		AnyTLSPort: 19445,
		PanelPort:  19446,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SubToken) < 16 {
		t.Fatalf("expected SubToken initialized, got %q", c.SubToken)
	}
	c.Hy2Obfs = "salamander"
	c.Hy2ObfsPassword = "obfs-secret-pass"
	id, err := LoadIdentity(d)
	if err != nil {
		t.Fatal(err)
	}

	subs := ClashSubURLs(c, "203.0.113.10", "2001:db8::10")
	if len(subs) != 2 {
		t.Fatalf("expected 2 subscription links for dual-stack, got %d: %+v", len(subs), subs)
	}
	wantV4 := "http://203.0.113.10:19446/sub/" + c.SubToken + "/clash.yaml"
	wantV6 := "http://[2001:db8::10]:19446/sub/" + c.SubToken + "/clash.yaml"
	if subs[0].URL != wantV4 || subs[1].URL != wantV6 {
		t.Fatalf("unexpected sub URLs: %+v", subs)
	}
	if strings.Contains(subs[0].URL, c.PanelPath) {
		t.Fatalf("subscription URL leaked hidden panel path: %s", subs[0].URL)
	}

	cIPv4 := c
	cIPv4.Inbound = "ipv4"
	if s4 := ClashSubURLs(cIPv4, "203.0.113.10", "2001:db8::10"); len(s4) != 1 || s4[0].URL != wantV4 {
		t.Fatalf("ipv4 inbound sub filter failed: %+v", s4)
	}

	cHost := c
	cHost.Hosts = []string{"node.example.com", "node.example.com"}
	if sHost := ClashSubURLs(cHost, "203.0.113.10", ""); len(sHost) != 2 || !strings.HasPrefix(sHost[0].URL, "http://node.example.com:19446/sub/") {
		t.Fatalf("custom host sub URL failed: %+v", sHost)
	}
	docDup, countDup, err := ClashYAML(cHost, id, "203.0.113.10", "")
	if err != nil || countDup != 8 {
		t.Fatalf("expected 8 proxies for 2 hosts x 4 protocols, got count=%d err=%v", countDup, err)
	}
	if !strings.Contains(docDup, "#2") {
		t.Fatalf("expected duplicate proxy names deduplicated with #2:\n%s", docDup)
	}

	doc, count, err := ClashYAML(c, id, "203.0.113.10", "")
	if err != nil || count != 4 {
		t.Fatalf("expected 4 proxies, got count=%d err=%v", count, err)
	}
	for _, want := range []string{
		`type: vless`,
		`flow: "xtls-rprx-vision"`,
		`client-fingerprint: chrome`,
		`type: hysteria2`,
		`obfs: salamander`,
		`obfs-password: "obfs-secret-pass"`,
		`type: tuic`,
		`congestion-controller: cubic`,
		`udp-relay-mode: native`,
		`heartbeat-interval: 10000`,
		`type: anytls`,
		`fingerprint: "` + id.CertPinHex + `"`,
		`name: "香港\"特区:01 VLESS"`,
		`- MATCH,节点选择`,
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("ClashYAML missing %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "udp: false") {
		t.Fatalf("expected all Clash proxies to enable UDP, got udp: false:\n%s", doc)
	}

	// 验证仅启用 TXWarp 时不会生成空 Clash 订阅
	warpOnly := c
	f := false
	warpOnly.RealityEnabled = &f
	warpOnly.Hy2Enabled = &f
	warpOnly.TUICEnabled = &f
	warpOnly.AnyTLSEnabled = &f
	if HasClashProxies(warpOnly) {
		t.Fatal("expected HasClashProxies=false when only TXWarp enabled")
	}
	if got := ClashSubURLs(warpOnly, "203.0.113.10", ""); len(got) != 0 {
		t.Fatalf("expected no Clash sub links for txwarp-only, got %+v", got)
	}
	if _, _, err := ClashYAML(warpOnly, id, "203.0.113.10", ""); err == nil {
		t.Fatal("expected ClashYAML error when only TXWarp enabled")
	}

	// 验证旧配置缺少 SubToken 时自动补全
	c.SubToken = ""
	if changed, err := EnsureMultiProtocolIdentity(d, &c); err != nil || !changed || len(c.SubToken) < 16 {
		t.Fatalf("expected EnsureMultiProtocolIdentity to backfill SubToken, changed=%v token=%q err=%v", changed, c.SubToken, err)
	}
}

func TestSubscriptionHTTPAndPanelHTTPSIsolation(t *testing.T) {
	r, s, cl, base, password := panelFixture(t)
	cfg := r.config()

	// 明文 HTTP 可直接拉取订阅，但严禁访问面板页面与登录接口
	httpSrv := httptest.NewServer(r)
	t.Cleanup(httpSrv.Close)

	subPath := "/sub/" + cfg.SubToken + "/clash.yaml"
	res, err := http.Get(httpSrv.URL + subPath)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("HTTP sub GET status=%d, want 200", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.Contains(ct, "text/yaml") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	if res.Header.Get("Profile-Update-Interval") != "24" {
		t.Fatalf("missing Profile-Update-Interval header: %q", res.Header.Get("Profile-Update-Interval"))
	}

	for _, bad := range []string{
		"/sub/wrong-token/clash.yaml",
		"/sub/" + cfg.SubToken + "/other.yaml",
		"/" + cfg.PanelPath + "/",
		"/" + cfg.PanelPath + "/api/login",
	} {
		rBad, err := http.Get(httpSrv.URL + bad)
		if err != nil {
			t.Fatal(err)
		}
		rBad.Body.Close()
		if rBad.StatusCode != http.StatusNotFound {
			t.Fatalf("HTTP %s status=%d, want 404", bad, rBad.StatusCode)
		}
	}

	// HTTPS 面板正常登录与获取订阅列表/二维码/重置令牌
	call(t, cl, "POST", base+"api/login", map[string]string{"password": password}, 200)
	resSubs, err := cl.Get(base + "api/subscriptions")
	if err != nil {
		t.Fatal(err)
	}
	var subs []ClashSubLink
	if err := json.NewDecoder(resSubs.Body).Decode(&subs); err != nil {
		t.Fatal(err)
	}
	resSubs.Body.Close()
	if len(subs) != 2 || !strings.Contains(subs[0].URL, cfg.SubToken) {
		t.Fatalf("unexpected api/subscriptions payload: %+v", subs)
	}

	resQR, err := cl.Get(base + "api/qr?sub=0")
	if err != nil {
		t.Fatal(err)
	}
	var head [8]byte
	_, _ = resQR.Body.Read(head[:])
	resQR.Body.Close()
	if resQR.StatusCode != http.StatusOK || !bytes.Equal(head[:4], []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("expected PNG QR code for sub=0, got status=%d head=%x", resQR.StatusCode, head[:4])
	}

	// 重置密钥后旧 SubToken 失效，新 SubToken 生效
	call(t, cl, "POST", base+"api/token/reset", map[string]any{}, 200)
	newCfg := r.config()
	if newCfg.SubToken == cfg.SubToken {
		t.Fatal("expected SubToken rotated on token/reset")
	}
	oldRes, err := cl.Get(s.URL + subPath)
	if err != nil {
		t.Fatal(err)
	}
	oldRes.Body.Close()
	if oldRes.StatusCode != http.StatusNotFound {
		t.Fatalf("expected old SubToken to return 404, got %d", oldRes.StatusCode)
	}
	newRes, err := http.Get(httpSrv.URL + "/sub/" + newCfg.SubToken + "/clash.yaml")
	if err != nil {
		t.Fatal(err)
	}
	newRes.Body.Close()
	if newRes.StatusCode != http.StatusOK {
		t.Fatalf("expected rotated SubToken to return 200, got %d", newRes.StatusCode)
	}
}

func TestDemuxPanelListenerHTTPAndHTTPS(t *testing.T) {
	detectIPs = func(context.Context) (string, string) { return "127.0.0.1", "" }
	d := Dir(t.TempDir())
	c, _, err := Init(d, "DemuxNode", InitPorts{
		WarpPort:   19541,
		VLESSPort:  19542,
		Hy2Port:    19543,
		TUICPort:   19544,
		AnyTLSPort: 19545,
		PanelPort:  19546,
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runtime{Dir: d, cfg: c, id: id, started: time.Now(), logs: newRing(32), auth: newSessions()}
	cert, err := tls.LoadX509KeyPair(d.Cert(), d.Key())
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, httpLn, stopDemux := demuxPanelListener(ln)
	httpsSrv := &http.Server{Handler: r, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}}
	httpSrv := &http.Server{Handler: r}
	t.Cleanup(func() {
		stopDemux()
		_ = httpsSrv.Close()
		_ = httpSrv.Close()
	})
	go func() { _ = httpsSrv.ServeTLS(tlsLn, "", "") }()
	go func() { _ = httpSrv.Serve(httpLn) }()

	addr := ln.Addr().String()

	// 同端口 HTTP 拉取订阅 -> 200
	httpClient := &http.Client{Timeout: 5 * time.Second}
	resSub, err := httpClient.Get("http://" + addr + "/sub/" + c.SubToken + "/clash.yaml")
	if err != nil {
		t.Fatal(err)
	}
	resSub.Body.Close()
	if resSub.StatusCode != http.StatusOK {
		t.Fatalf("same-port HTTP subscription failed: %d", resSub.StatusCode)
	}

	// 同端口 HTTP 访问面板 -> 404
	resHTTPPanel, err := httpClient.Get("http://" + addr + "/" + c.PanelPath + "/")
	if err != nil {
		t.Fatal(err)
	}
	resHTTPPanel.Body.Close()
	if resHTTPPanel.StatusCode != http.StatusNotFound {
		t.Fatalf("same-port HTTP panel should be 404, got %d", resHTTPPanel.StatusCode)
	}

	// 同端口 HTTPS 访问面板 -> 200
	httpsClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resHTTPSPanel, err := httpsClient.Get("https://" + addr + "/" + c.PanelPath + "/")
	if err != nil {
		t.Fatal(err)
	}
	resHTTPSPanel.Body.Close()
	if resHTTPSPanel.StatusCode != http.StatusOK {
		t.Fatalf("same-port HTTPS panel failed: %d", resHTTPSPanel.StatusCode)
	}
}
