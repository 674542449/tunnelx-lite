package app

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"github.com/xtls/reality"
)

func freeAddr(t *testing.T) string {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().String()
}

func testServer(t *testing.T, allowed string) share.Link {
	priv, pub, _ := warp.GenerateKeyPair()
	tok := make([]byte, 32)
	rand.Read(tok)
	token := base64.RawURLEncoding.EncodeToString(tok)
	listen := freeAddr(t)
	s, err := server.New(config.Server{WarpListen: listen, WarpPrivateKey: priv, Tokens: []string{token}, AllowedPrivateTargets: []string{allowed}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	for i := 0; i < 50; i++ {
		if s.WarpAddr() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_, port, _ := net.SplitHostPort(listen)
	p, _ := strconv.Atoi(port)
	return share.Link{Protocol: share.WarpScheme, Name: "测试", Host: "127.0.0.1", Port: p, Token: token, WarpPublicKey: pub}
}

func TestImportConnectProxyAndWrongKey(t *testing.T) {
	site := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello txlite") })}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go site.Serve(ln)
	defer site.Close()
	link := testServer(t, ln.Addr().String())

	e, err := New(t.TempDir(), Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, _, err = e.Import("随便一段文字"); err == nil {
		t.Fatal("text without a link was imported")
	}
	added, _, err := e.Import("  " + link.String() + "\n")
	if err != nil || added != 1 {
		t.Fatal("import failed", added, err)
	}
	if _, updated, _ := e.Import(link.String()); updated != 1 || len(e.Servers()) != 1 {
		t.Fatal("re-importing the same link created a duplicate")
	}
	id := e.Servers()[0].ID
	if strings.Contains(e.Servers()[0].Name+e.Servers()[0].Host, link.Token) {
		t.Fatal("token leaked into the UI view")
	}
	if err = e.SaveProxyMode(routing.Global, ""); err != nil {
		t.Fatal(err)
	}
	if ms, err := e.Probe(id); err != nil || ms <= 0 {
		t.Fatal("probe failed", ms, err)
	}
	if err = e.Connect(id, false); err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse("http://" + e.Settings().HTTP)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	res, err := c.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "hello txlite" {
		t.Fatal("unexpected body through proxy", string(body))
	}
	if st := e.Status(); st["connection_state"] != "connected" || st["transport"] != "txwarp" {
		t.Fatal("status does not report a connected TXWarp session", st)
	}
	if err = e.Disconnect(); err != nil {
		t.Fatal(err)
	}

	wrong := link
	tok := make([]byte, 32)
	rand.Read(tok)
	wrong.Token = base64.RawURLEncoding.EncodeToString(tok)
	wrong.Name = "旧密钥"
	e.Import(wrong.String())
	var wrongID string
	for _, s := range e.Servers() {
		if s.Name == "旧密钥" {
			wrongID = s.ID
		}
	}
	err = e.Connect(wrongID, false)
	if err == nil {
		t.Fatal("wrong key must be rejected", err)
	}
	if e.Remove(wrongID) != nil || len(e.Servers()) != 1 {
		t.Fatal("remove failed")
	}

	// A second engine on the same directory reads the DPAPI-protected list back.
	again, err := New(e.root, e.Settings())
	if err != nil || len(again.Servers()) != 1 || again.startupWarning != "" {
		t.Fatal("server list did not survive a restart", err, again.startupWarning)
	}
}

func TestHotSwitchRoutingModeAndTUNPreference(t *testing.T) {
	link := testServer(t, "127.0.0.1:9")
	dir := t.TempDir()
	e, err := New(dir, Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, _, err = e.Import(link.String()); err != nil {
		t.Fatal(err)
	}
	id := e.Servers()[0].ID
	if err = e.SaveProxyMode(routing.Bypass, ""); err != nil {
		t.Fatal(err)
	}
	if err = e.Connect(id, false); err != nil {
		t.Fatal(err)
	}
	// Switching between bypass_cn and global while connected must succeed without disconnecting.
	if err = e.SaveProxyMode(routing.Global, "corp.example"); err != nil {
		t.Fatalf("hot switch to global failed: %v", err)
	}
	if st := e.Status(); st["connected"] != true || st["preferences"].(Preferences).ProxyMode != routing.Global {
		t.Fatalf("unexpected state after hot switch: %+v", st)
	}
	if err = e.SaveProxyMode(routing.Bypass, ""); err != nil {
		t.Fatalf("hot switch back to bypass_cn failed: %v", err)
	}
	// Updating anti-pollution DNS override while connected must also succeed live.
	if err = e.SaveDNS(true, "https://223.5.5.5/dns-query\nhttps://223.6.6.6/dns-query", "1.1.1.1:53"); err != nil {
		t.Fatalf("live SaveDNS failed: %v", err)
	}
	if err = e.SaveDNS(true, "http://insecure.example/dns-query", ""); err == nil {
		t.Fatal("accepted non-HTTPS DoH URL")
	}
	// Toggling TUN while connected must still require disconnect.
	if err = e.SaveTUN(true); err == nil {
		t.Fatal("SaveTUN succeeded while connected")
	}
	if err = e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err = e.SaveTUN(true); err != nil {
		t.Fatalf("SaveTUN while disconnected failed: %v", err)
	}
	again, err := New(dir, e.Settings())
	if err != nil || !again.Status()["tun_enabled"].(bool) {
		t.Fatalf("TUNEnabled did not persist across restart: %v", err)
	}
}

func TestAlibabaPresetCloseActionAndFastShutdownWhileConnecting(t *testing.T) {
	// 启动一个光接受 TCP 连接但永不回包的黑洞监听，模拟被墙/丢包节点握手卡住 15s 的极端退出场景
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	go func() {
		for {
			c, err := blackhole.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, bhPortStr, _ := net.SplitHostPort(blackhole.Addr().String())
	bhPort, _ := strconv.Atoi(bhPortStr)

	_, pub, _ := warp.GenerateKeyPair()
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	wLink := share.Link{
		Protocol:      share.WarpScheme,
		Name:          "黑洞测试节点",
		Host:          "127.0.0.1",
		Port:          bhPort,
		Token:         base64.RawURLEncoding.EncodeToString(tok),
		WarpPublicKey: pub,
	}

	dir := t.TempDir()
	e, err := New(dir, Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	if e.CloseAction() != "ask" {
		t.Fatalf("expected default CloseAction=ask, got %q", e.CloseAction())
	}
	if err := e.SaveCloseAction("invalid"); err == nil {
		t.Fatal("accepted invalid close action")
	}
	if err := e.SaveCloseAction("tray"); err != nil || e.CloseAction() != "tray" {
		t.Fatalf("SaveCloseAction(tray) failed: %v %q", err, e.CloseAction())
	}
	if err := e.SaveDirectPresets([]string{"alibaba", "tencent"}); err != nil {
		t.Fatalf("SaveDirectPresets([alibaba, tencent]) failed: %v", err)
	}

	if _, _, err := e.Import(wLink.String()); err != nil {
		t.Fatal(err)
	}
	id := e.Servers()[0].ID

	// 发起异步连接（将阻塞在黑洞 ServerInit 读取上），验证 Shutdown() 能瞬间中断退出而非卡死 12~15 秒
	connDone := make(chan error, 1)
	go func() { connDone <- e.Connect(id, false) }()
	time.Sleep(120 * time.Millisecond)

	start := time.Now()
	if err := e.Shutdown(); err != nil {
		t.Fatalf("Shutdown() returned error: %v", err)
	}
	// 连续调用 Shutdown() 必须幂等瞬时返回
	if err := e.Shutdown(); err != nil {
		t.Fatalf("second Shutdown() returned error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Shutdown() hung for %v while connecting to blackhole server", elapsed)
	}
	<-connDone

	reloaded, err := New(dir, e.Settings())
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	if reloaded.CloseAction() != "tray" {
		t.Fatalf("CloseAction did not persist across restart: got %q", reloaded.CloseAction())
	}
	presets := reloaded.Status()["direct_presets"].([]string)
	if len(presets) != 2 || presets[0] != "tencent" || presets[1] != "alibaba" {
		t.Fatalf("DirectPresets order/persistence mismatch: %+v", presets)
	}
}

type appTestPeekConn struct {
	net.Conn
	br *bufio.Reader
}

func (p *appTestPeekConn) Peek(n int) ([]byte, error) { return p.br.Peek(n) }
func (p *appTestPeekConn) Read(b []byte) (int, error) { return p.br.Read(b) }

type forbidPrivateDialer struct{}

func (forbidPrivateDialer) ResolveTarget(_ context.Context, _, _ string) ([]net.IP, int) {
	return nil, 403
}
func (forbidPrivateDialer) DialTargetTCP(_ context.Context, _ []net.IP, _ string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (forbidPrivateDialer) DialTargetUDP(_ net.IP, _ int) (*net.UDPConn, error) {
	return nil, net.ErrClosed
}

func TestConnectWaitsForStartupLifecycleAndRetriesTransientDrop(t *testing.T) {
	priv, pub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	tok := base64.RawURLEncoding.EncodeToString(tokRaw)
	wsrv, err := warp.NewServer(warp.ServerConfig{
		PrivateKey: priv,
		Tokens:     []string{tok},
		Dialer:     forbidPrivateDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var accepts atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// 模拟首条跨境 TCP 连接被运营商瞬时重置（RST/EOF），验证 verifyGateway 自动重试恢复
			if accepts.Add(1) == 1 {
				_ = c.Close()
				continue
			}
			go func(raw net.Conn) {
				pc := &appTestPeekConn{Conn: raw, br: bufio.NewReaderSize(raw, 4096)}
				if !wsrv.TryHandleConn(ctx, pc) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	wLink := share.Link{
		Protocol:      share.WarpScheme,
		Name:          "瞬断重试节点",
		Host:          "127.0.0.1",
		Port:          port,
		Token:         tok,
		WarpPublicKey: pub,
	}

	e, err := New(t.TempDir(), Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, _, err := e.Import(wLink.String()); err != nil {
		t.Fatal(err)
	}
	id := e.Servers()[0].ID

	// 模拟客户端刚启动时 RestoreProxyAtStartup 短暂持有 lifecycle 锁 350ms，此时用户立即点击连接不应报错失败
	e.lifecycle.Lock()
	go func() {
		time.Sleep(350 * time.Millisecond)
		e.lifecycle.Unlock()
	}()

	if err := e.Connect(id, false); err != nil {
		t.Fatalf("Connect failed when startup lifecycle held + first conn dropped: %v", err)
	}
	st := e.Status()
	if st["connection_state"] != "connected" || st["transport"] != "txwarp" {
		t.Fatalf("expected connected txwarp state, got %+v", st)
	}
	if accepts.Load() < 2 {
		t.Fatalf("expected verifyGateway retry after dropped first conn, accepts=%d", accepts.Load())
	}
}

func TestDescribeGatewayErrorClassification(t *testing.T) {
	if got := describeGatewayError(context.DeadlineExceeded, "Mihomo", "anytls"); !strings.Contains(got, "AnyTLS 握手超时") || !strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected anytls timeout classification: %q", got)
	}
	if got := describeGatewayError(context.DeadlineExceeded, "", "txwarp"); !strings.Contains(got, "TXWarp 握手超时") {
		t.Fatalf("unexpected txwarp timeout classification: %q", got)
	}
	if got := describeGatewayError(context.DeadlineExceeded, "Mihomo", "vless"); !strings.Contains(got, "REALITY 握手超时") || !strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected vless timeout classification: %q", got)
	}
	if got := describeGatewayError(context.DeadlineExceeded, "", "hysteria2"); !strings.Contains(got, "Hysteria 2 连接超时") {
		t.Fatalf("unexpected hy2 timeout classification: %q", got)
	}
	if got := describeGatewayError(context.DeadlineExceeded, "", "tuic"); !strings.Contains(got, "TUIC v5 连接超时") {
		t.Fatalf("unexpected tuic timeout classification: %q", got)
	}
	if got := describeGatewayError(io.EOF, "", "anytls"); !strings.Contains(got, "连接被远端重置") {
		t.Fatalf("unexpected EOF classification: %q", got)
	}
	if got := describeGatewayError(syscall.Errno(10054), "Clash", "txwarp"); !strings.Contains(got, "重置") || !strings.Contains(got, "Clash") {
		t.Fatalf("unexpected reset errno classification: %q", got)
	}
	if got := describeGatewayError(&vless.RealityAuthError{Msg: "bad hmac"}, "Mihomo", "vless"); !strings.Contains(got, "REALITY 安全校验未通过") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected reality auth error classification: %q", got)
	}
	if got := describeGatewayError(&config.CertPinError{}, "Mihomo", "hysteria2"); !strings.Contains(got, "服务器证书指纹校验未通过") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected cert pin classification: %q", got)
	}
	if got := describeGatewayError(syscall.Errno(10061), "Mihomo", "anytls"); !strings.Contains(got, "目标端口拒绝连接") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected connection refused classification: %q", got)
	}
}

func TestImportConnectAndProbeVLESSReality(t *testing.T) {
	const realitySNI = "itunes.apple.com"
	site := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello vless reality") })}
	siteLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go site.Serve(siteLn)
	defer site.Close()

	// 本地模拟 REALITY 伪装目标站
	dKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: realitySNI},
		DNSNames:     []string{realitySNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	dDER, _ := x509.CreateCertificate(rand.Reader, dTmpl, dTmpl, &dKey.PublicKey, dKey)
	destLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{dDER}, PrivateKey: dKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer destLn.Close()
	go func() {
		for {
			c, err := destLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 512)
				if n, err := conn.Read(buf); err == nil && n > 0 {
					_, _ = conn.Write([]byte("MOCK_REAL_DEST_OK"))
				}
			}(c)
		}
	}()
	destAddr := destLn.Addr().String()
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+realitySNI+" "+alpn, []int{})
	}

	dir := t.TempDir()
	certPEM, keyPEM, _ := pki.SelfSigned([]string{"bing.com"}, 5)
	certFile := filepath.Join(dir, "c.pem")
	keyFile := filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certFile, certPEM, 0600)
	_ = os.WriteFile(keyFile, keyPEM, 0600)
	block, _ := pem.Decode(certPEM)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	pinHex := config.CertPinSHA256(leaf)

	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	tok := base64.RawURLEncoding.EncodeToString(tokRaw)
	warpPriv, warpPub, _ := warp.GenerateKeyPair()
	vlessUUID := vless.GenerateUUID()
	rPriv, rPub, _ := vless.GenerateRealityKeyPair()
	rSID := vless.GenerateShortID()
	tuicUUID := vless.GenerateUUID()

	warpListen := freeAddr(t)
	vlessListen := freeAddr(t)
	hy2Listen := freeAddr(t)
	tuicListen := freeAddr(t)
	anyListen := freeAddr(t)
	s, err := server.New(config.Server{
		WarpListen:            warpListen,
		WarpPrivateKey:        warpPriv,
		Tokens:                []string{tok},
		VLESSListen:           vlessListen,
		RealityUUID:           vlessUUID,
		RealityPrivateKey:     rPriv,
		RealityShortID:        rSID,
		RealityDest:           destAddr,
		RealityNames:          []string{realitySNI},
		Hy2Listen:             hy2Listen,
		Hy2Password:           "hy2-app-pass",
		TUICListen:            tuicListen,
		TUICUUID:              tuicUUID,
		TUICPassword:          "tuic-app-pass",
		AnyTLSListen:          anyListen,
		AnyTLSPassword:        "anytls-app-pass",
		CertFile:              certFile,
		KeyFile:               keyFile,
		AllowedPrivateTargets: []string{siteLn.Addr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	for i := 0; i < 60; i++ {
		if s.WarpAddr() != nil && s.VLESSAddr() != nil && s.Hy2Addr() != nil && s.TUICAddr() != nil && s.AnyTLSAddr() != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	_, wPortStr, _ := net.SplitHostPort(warpListen)
	wPort, _ := strconv.Atoi(wPortStr)
	_, vPortStr, _ := net.SplitHostPort(vlessListen)
	vPort, _ := strconv.Atoi(vPortStr)
	_, hPortStr, _ := net.SplitHostPort(hy2Listen)
	hPort, _ := strconv.Atoi(hPortStr)
	_, tPortStr, _ := net.SplitHostPort(tuicListen)
	tPort, _ := strconv.Atoi(tPortStr)
	_, aPortStr, _ := net.SplitHostPort(anyListen)
	aPort, _ := strconv.Atoi(aPortStr)

	warpLink := share.Link{Protocol: share.WarpScheme, Name: "TXWarp", Host: "127.0.0.1", Port: wPort, Token: tok, WarpPublicKey: warpPub}
	vlessURL := vless.ShareURL(vlessUUID, "127.0.0.1", vPort, realitySNI, rPub, rSID, "REALITY")
	hy2Link := share.Link{Protocol: share.Hy2Scheme, Name: "Hy2", Host: "127.0.0.1", Port: hPort, Token: "hy2-app-pass", ServerName: "bing.com", CertPin: pinHex, Insecure: true}
	tuicLink := share.Link{Protocol: share.TUICScheme, Name: "TUIC", Host: "127.0.0.1", Port: tPort, UUID: tuicUUID, Token: "tuic-app-pass", ServerName: "bing.com", CertPin: pinHex, Insecure: true}
	anyLink := share.Link{Protocol: share.AnyTLSScheme, Name: "AnyTLS", Host: "127.0.0.1", Port: aPort, Token: "anytls-app-pass", ServerName: "bing.com", CertPin: pinHex, Insecure: true}

	e, err := New(t.TempDir(), Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	added, _, err := e.Import(warpLink.String() + "\n" + vlessURL + "\n" + hy2Link.String() + "\n" + tuicLink.String() + "\n" + anyLink.String())
	if err != nil || added != 5 || len(e.Servers()) != 5 {
		t.Fatalf("expected all 5 protocols coexisting, added=%d len=%d err=%v", added, len(e.Servers()), err)
	}
	var vlessID string
	for _, sv := range e.Servers() {
		if sv.Protocol == "vless" {
			vlessID = sv.ID
		}
	}
	if vlessID == "" {
		t.Fatalf("missing vless server view: %+v", e.Servers())
	}
	if err := e.SaveProxyMode(routing.Global, ""); err != nil {
		t.Fatal(err)
	}
	if ms, err := e.Probe(vlessID); err != nil || ms <= 0 {
		t.Fatalf("Probe vless failed: ms=%d err=%v", ms, err)
	}
	if err := e.Connect(vlessID, false); err != nil {
		t.Fatalf("Connect vless failed: %v", err)
	}
	proxyURL, _ := url.Parse("http://" + e.Settings().HTTP)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	res, err := hc.Get("http://" + siteLn.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "hello vless reality" {
		t.Fatalf("unexpected vless proxy response: %q", string(body))
	}
	if st := e.Status(); st["connection_state"] != "connected" || st["transport"] != "vless" {
		t.Fatalf("unexpected status after vless connect: %+v", st)
	}
	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}

	_, badPub, _ := vless.GenerateRealityKeyPair()
	badURL := vless.ShareURL(vlessUUID, "127.0.0.1", vPort, realitySNI, badPub, rSID, "错误公钥")
	if _, _, err := e.Import(badURL); err != nil {
		t.Fatal(err)
	}
	var badID string
	for _, sv := range e.Servers() {
		if sv.Name == "错误公钥" {
			badID = sv.ID
		}
	}
	if err := e.Connect(badID, false); err == nil || !strings.Contains(err.Error(), "REALITY 安全校验未通过") {
		t.Fatalf("expected REALITY security error for wrong pbk, got %v", err)
	}

	// 验证 Hysteria 2 / TUIC / AnyTLS 均可通过 Engine 正常建连、在线 Probe 复用和 HTTP 转发
	for _, proto := range []string{"hysteria2", "tuic", "anytls"} {
		var nid string
		for _, sv := range e.Servers() {
			if sv.Protocol == proto {
				nid = sv.ID
			}
		}
		if nid == "" {
			t.Fatalf("missing %s node", proto)
		}
		if ms, err := e.Probe(nid); err != nil || ms <= 0 {
			t.Fatalf("Probe(%s) failed: ms=%d err=%v", proto, ms, err)
		}
		if err := e.Connect(nid, false); err != nil {
			t.Fatalf("Connect(%s) failed: %v", proto, err)
		}
		if ms, err := e.Probe(nid); err != nil || ms <= 0 {
			t.Fatalf("connected Probe(%s) failed: ms=%d err=%v", proto, ms, err)
		}
		resp, err := hc.Get("http://" + siteLn.Addr().String() + "/")
		if err != nil {
			t.Fatalf("GET via %s failed: %v", proto, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "hello vless reality" {
			t.Fatalf("unexpected body via %s: %q", proto, string(b))
		}
		if err := e.Disconnect(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProbeConnectedTXWarpReusesActiveStripe(t *testing.T) {
	const realitySNI = "itunes.apple.com"
	site := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello txwarp") })}
	siteLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go site.Serve(siteLn)
	defer site.Close()

	// 本地模拟 REALITY 伪装目标站
	dKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: realitySNI},
		DNSNames:     []string{realitySNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	dDER, _ := x509.CreateCertificate(rand.Reader, dTmpl, dTmpl, &dKey.PublicKey, dKey)
	destLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{dDER}, PrivateKey: dKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer destLn.Close()
	go func() {
		for {
			c, err := destLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 512)
				if n, err := conn.Read(buf); err == nil && n > 0 {
					_, _ = conn.Write([]byte("MOCK_REAL_DEST_OK"))
				}
			}(c)
		}
	}()
	destAddr := destLn.Addr().String()
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+realitySNI+" "+alpn, []int{})
	}

	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	tok := base64.RawURLEncoding.EncodeToString(tokRaw)
	warpPriv, warpPub, _ := warp.GenerateKeyPair()
	_, rPub, _ := vless.GenerateRealityKeyPair()
	rPriv := ""
	rPriv, rPub, _ = vless.GenerateRealityKeyPair()
	rSID := vless.GenerateShortID()

	srvAddr := freeAddr(t)
	s, err := server.New(config.Server{
		WarpListen:            srvAddr,
		WarpPrivateKey:        warpPriv,
		RealityPrivateKey:     rPriv,
		RealityShortID:        rSID,
		RealityDest:           destAddr,
		RealityNames:          []string{realitySNI},
		Tokens:                []string{tok},
		AllowedPrivateTargets: []string{siteLn.Addr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	for i := 0; i < 50; i++ {
		if c, e := net.Dial("tcp", srvAddr); e == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 前置本地 TCP 转发器：连接就绪后模拟端口级“放行旧连接、阻断新接入”黑洞
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	var totalAccepts atomic.Int64
	var newAcceptsWhileBlocked atomic.Int64
	var blockNewAccept atomic.Bool
	go func() {
		for {
			clientConn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			totalAccepts.Add(1)
			if blockNewAccept.Load() {
				newAcceptsWhileBlocked.Add(1)
				go func(c net.Conn) {
					defer c.Close()
					<-ctx.Done()
				}(clientConn)
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.DialTimeout("tcp", srvAddr, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(clientConn)
		}
	}()

	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	warpLink := share.Link{
		Protocol:           share.WarpScheme,
		Name:               "TXWarp REALITY",
		Host:               "127.0.0.1",
		Port:               proxyPort,
		Token:              tok,
		ServerName:         realitySNI,
		WarpPublicKey:      warpPub,
		RealityPublicKey:   rPub,
		RealityShortID:     rSID,
		RealityFingerprint: "chrome",
	}

	e, err := New(t.TempDir(), Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	added, _, err := e.Import(warpLink.String())
	if err != nil || added != 1 {
		t.Fatalf("import txwarp failed: added=%d err=%v", added, err)
	}
	warpID := e.Servers()[0].ID
	if err := e.SaveProxyMode(routing.Global, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(warpID, false); err != nil {
		t.Fatalf("connect txwarp failed: %v", err)
	}

	// 验证代理数据链路正常，并等待 Prewarm 备用条带建连落稳后再开启“仅拦新接入”
	proxyURL, _ := url.Parse("http://" + e.Settings().HTTP)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	res, err := hc.Get("http://" + siteLn.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "hello txwarp" {
		t.Fatalf("unexpected proxy response: %q", string(body))
	}
	deadline := time.Now().Add(2 * time.Second)
	for totalAccepts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// 开启阻断新连接，调用 Engine.Probe：必须复用当前活跃条带测出延迟且新增连接数为 0
	blockNewAccept.Store(true)
	ms, err := e.Probe(warpID)
	if err != nil || ms <= 0 {
		t.Fatalf("expected connected TXWarp Probe to reuse active stripe without dialing new conn, got ms=%d err=%v", ms, err)
	}
	if got := newAcceptsWhileBlocked.Load(); got != 0 {
		t.Fatalf("expected 0 new TCP accepts during connected TXWarp Probe, got %d", got)
	}

	// 若同一节点覆盖导入了不同的公钥/REALITY 参数，sameActiveEndpointConfig 必须返回 false 以防误复用旧连接
	e.mu.Lock()
	curMux := e.mux
	e.mu.Unlock()
	_, altWarpPub, _ := warp.GenerateKeyPair()
	changedWarpLink := warpLink
	changedWarpLink.WarpPublicKey = altWarpPub
	if sameActiveEndpointConfig(curMux, changedWarpLink) {
		t.Fatal("expected sameActiveEndpointConfig to reject modified WarpPublicKey")
	}
	_, altRPub, _ := vless.GenerateRealityKeyPair()
	changedRealityLink := warpLink
	changedRealityLink.RealityPublicKey = altRPub
	if sameActiveEndpointConfig(curMux, changedRealityLink) {
		t.Fatal("expected sameActiveEndpointConfig to reject modified RealityPublicKey")
	}
	if !sameActiveEndpointConfig(curMux, warpLink) {
		t.Fatal("expected sameActiveEndpointConfig to match identical active TXWarp link")
	}

	// 验证 Hysteria 2 / TUIC 的新增校验字段变更时不被误判为同配置复用
	hyBase, err := client.New(config.Client{
		Protocol:     "hysteria2",
		Transport:    "hysteria2",
		ServerIP:     "127.0.0.1",
		Port:         10002,
		Token:        "hy-pass",
		ServerName:   "bing.com",
		Insecure:     true,
		UpMbps:       100,
		DownMbps:     200,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hyBase.Close()
	hyLink := share.Link{
		Protocol:   share.Hy2Scheme,
		Host:       "example.com",
		Port:       10002,
		Token:      "hy-pass",
		ServerName: "bing.com",
		Insecure:   true,
		UpMbps:     100,
		DownMbps:   200,
	}
	if !sameActiveEndpointConfig(hyBase, hyLink) {
		t.Fatal("expected matching Hy2 config to return true")
	}
	hyModified := hyLink
	hyModified.Insecure = false
	if sameActiveEndpointConfig(hyBase, hyModified) {
		t.Fatal("expected modified Insecure to return false")
	}
	hyModified = hyLink
	hyModified.UpMbps = 50
	if sameActiveEndpointConfig(hyBase, hyModified) {
		t.Fatal("expected modified UpMbps to return false")
	}
}
