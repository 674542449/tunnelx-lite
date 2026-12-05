package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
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

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/warp"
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
	dir := t.TempDir()
	inner, public := "edge.txlite.invalid", "gate.txlite.invalid"
	certPEM, keyPEM, _ := pki.SelfSigned([]string{inner, public}, 1)
	key, list, _ := pki.ECH(public)
	keyJSON, _ := json.Marshal(key)
	for n, b := range map[string][]byte{"c.pem": certPEM, "k.pem": keyPEM, "e.json": keyJSON} {
		os.WriteFile(filepath.Join(dir, n), b, 0600)
	}
	tok := make([]byte, 32)
	rand.Read(tok)
	token := base64.RawURLEncoding.EncodeToString(tok)
	listen := freeAddr(t)
	s, err := server.New(config.Server{Listen: listen, CertFile: filepath.Join(dir, "c.pem"), KeyFile: filepath.Join(dir, "k.pem"), ECHKeyFile: filepath.Join(dir, "e.json"), InnerName: inner, InnerCertFile: filepath.Join(dir, "c.pem"), InnerKeyFile: filepath.Join(dir, "k.pem"), Tokens: []string{token}, AllowedPrivateTargets: []string{allowed}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	time.Sleep(200 * time.Millisecond)
	block, _ := pem.Decode(certPEM)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	_, port, _ := net.SplitHostPort(listen)
	p, _ := strconv.Atoi(port)
	return share.Link{Name: "测试", Host: "127.0.0.1", Port: p, Token: token, ServerName: inner, ECHConfig: base64.StdEncoding.EncodeToString(list), CertPin: config.CertPin(leaf)}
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
	if st := e.Status(); st["connection_state"] != "connected" || st["ech"] != true {
		t.Fatal("status does not report an ECH connection", st)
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
	if err == nil || !strings.Contains(err.Error(), "密钥认证失败") {
		t.Fatal("wrong key must report an authentication failure", err)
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
	if got := describeGatewayError(context.DeadlineExceeded, "Mihomo", false); !strings.Contains(got, "TLS 握手超时") || !strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected timeout classification: %q", got)
	}
	if got := describeGatewayError(context.DeadlineExceeded, "", true); !strings.Contains(got, "TXWarp 握手超时") {
		t.Fatalf("unexpected txwarp timeout classification: %q", got)
	}
	if got := describeGatewayError(io.EOF, "", false); !strings.Contains(got, "连接被远端或中间网络重置") {
		t.Fatalf("unexpected EOF classification: %q", got)
	}
	if got := describeGatewayError(syscall.Errno(10054), "Clash", false); !strings.Contains(got, "连接被远端或中间网络重置") || !strings.Contains(got, "Clash") {
		t.Fatalf("unexpected reset errno classification: %q", got)
	}
	if got := describeGatewayError(&tls.ECHRejectionError{}, "Mihomo", false); !strings.Contains(got, "ECH 加密握手被服务器拒绝") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected ECH rejection classification: %q", got)
	}
	if got := describeGatewayError(&config.CertPinError{}, "Mihomo", false); !strings.Contains(got, "服务器证书校验未通过") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected cert pin classification: %q", got)
	}
	if got := describeGatewayError(syscall.Errno(10061), "Mihomo", false); !strings.Contains(got, "目标端口拒绝连接") || strings.Contains(got, "Mihomo") {
		t.Fatalf("unexpected connection refused classification: %q", got)
	}
}
