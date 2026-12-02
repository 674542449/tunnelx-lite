package mobile

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

func makeTestLink(t *testing.T, name string) string {
	t.Helper()
	certPEM, _, err := pki.SelfSigned([]string{"edge.txlite.invalid", "gw.txlite.invalid"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ech, _, err := pki.ECH("gw.txlite.invalid")
	if err != nil {
		t.Fatal(err)
	}
	list := binary.BigEndian.AppendUint16(nil, uint16(len(ech.Config)))
	list = append(list, ech.Config...)
	tok := make([]byte, 32)
	rand.Read(tok)
	l := share.Link{
		Name:       name,
		Host:       "203.0.113.10",
		Port:       443,
		Token:      hex.EncodeToString(tok),
		ServerName: "edge.txlite.invalid",
		ECHConfig:  base64.StdEncoding.EncodeToString(list),
		CertPin:    config.CertPin(cert),
	}
	return l.String()
}

func mustCall(t *testing.T, svc *Service, action string, req any) map[string]any {
	t.Helper()
	var payload []byte
	if req != nil {
		payload, _ = json.Marshal(req)
	}
	raw := svc.Call(action, payload)
	var resp struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("%s invalid json %q: %v", action, string(raw), err)
	}
	if !resp.OK {
		t.Fatalf("%s failed: %s", action, resp.Error)
	}
	var out map[string]any
	_ = json.Unmarshal(resp.Data, &out)
	return out
}

func TestMobileCoreRPCFlow(t *testing.T) {
	var svc Service
	if err := svc.Init(t.TempDir(), "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Import link with emoji name (verifying full UTF-8 fidelity).
	link := makeTestLink(t, "🇭🇰 香港测试节点")
	imp := mustCall(t, &svc, "import", map[string]string{"text": link})
	if int(imp["added"].(float64)) != 1 {
		t.Fatalf("expected added=1, got %v", imp)
	}

	rawServers := svc.Call("servers", nil)
	var srvResp struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawServers, &srvResp); err != nil || !srvResp.OK || len(srvResp.Data) != 1 {
		t.Fatalf("servers failed: %s", string(rawServers))
	}
	id := srvResp.Data[0].ID
	if srvResp.Data[0].Name != "🇭🇰 香港测试节点" {
		t.Fatalf("emoji name corrupted: %q", srvResp.Data[0].Name)
	}

	mustCall(t, &svc, "rename", map[string]string{"id": id, "name": "🇯🇵 东京高速"})
	mustCall(t, &svc, "save_mode", map[string]string{"mode": "global", "direct_domains": "corp.example.com"})
	mustCall(t, &svc, "save_direct_presets", map[string]any{"presets": []string{"netease", "tencent"}})
	mustCall(t, &svc, "save_dns", map[string]any{"enabled": true, "domestic": "https://223.5.5.5/dns-query", "remote": "1.1.1.1:53"})
	mustCall(t, &svc, "save_transport", map[string]string{"transport": "tcp"})

	st := mustCall(t, &svc, "status", nil)
	if st["transport_preference"] != "tcp" {
		t.Fatalf("unexpected transport_preference: %v", st["transport_preference"])
	}
	if presets, ok := st["direct_presets"].([]any); !ok || len(presets) != 2 {
		t.Fatalf("unexpected direct_presets: %v", st["direct_presets"])
	}

	sh := mustCall(t, &svc, "share_link", map[string]string{"id": id})
	if sh["link"] == "" {
		t.Fatal("empty share link")
	}

	// Import TXWarp link alongside existing server (same host/port allowed with distinct protocol).
	_, warpPub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	wLink := share.Link{
		Protocol:      share.WarpScheme,
		Name:          "🚀 新加坡 TXWarp",
		Host:          "203.0.113.10",
		Port:          443,
		Token:         base64.RawURLEncoding.EncodeToString(tok),
		WarpPublicKey: warpPub,
	}
	impW := mustCall(t, &svc, "import", map[string]string{"text": wLink.String()})
	if int(impW["added"].(float64)) != 1 {
		t.Fatalf("expected txwarp added=1, got %v", impW)
	}
	rawServers2 := svc.Call("servers", nil)
	var srvResp2 struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawServers2, &srvResp2); err != nil || !srvResp2.OK || len(srvResp2.Data) != 2 {
		t.Fatalf("servers after txwarp import failed: %s", string(rawServers2))
	}
	if srvResp2.Data[1].Protocol != "txwarp" {
		t.Fatalf("unexpected txwarp server view: %+v", srvResp2.Data[1])
	}

	mustCall(t, &svc, "remove", map[string]string{"id": id})
}

func TestMobileCoreTXWarpConnectAndDiagnosticsNoCrash(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, err := pki.SelfSigned([]string{"warp-mobile-e2e.local"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "warp-cert.pem")
	keyFile := filepath.Join(dir, "warp-key.pem")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	tok := base64.RawURLEncoding.EncodeToString(tokRaw)
	warpPriv, warpPub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	listenAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort))
	srv, err := server.New(config.Server{
		Listen:         listenAddr,
		CertFile:       certFile,
		KeyFile:        keyFile,
		WarpPrivateKey: warpPriv,
		Tokens:         []string{tok},
		Network:        "tcp4",
		OutboundIP:     "ipv4",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx) }()
	for i := 0; i < 50; i++ {
		if c, e := net.DialTimeout("tcp4", listenAddr, 50*time.Millisecond); e == nil {
			_ = c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	wLink := share.Link{
		Protocol:      share.WarpScheme,
		Name:          "Android TXWarp 测试",
		Host:          "127.0.0.1",
		Port:          tcpPort,
		Token:         tok,
		WarpPublicKey: warpPub,
	}

	// Find two free loopback TCP ports for SOCKS5 and HTTP listeners.
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := l1.Addr().String()
	_ = l1.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpAddr := l2.Addr().String()
	_ = l2.Close()

	var svc Service
	if err := svc.Init(t.TempDir(), socksAddr, httpAddr); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	mustCall(t, &svc, "import", map[string]string{"text": wLink.String()})
	rawServers := svc.Call("servers", nil)
	var srvResp struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawServers, &srvResp); err != nil || !srvResp.OK || len(srvResp.Data) != 1 {
		t.Fatalf("servers failed: %s", string(rawServers))
	}
	nodeID := srvResp.Data[0].ID

	// Connect via Android ExternalTUN path (launches RunDiagnostics + health checks).
	mustCall(t, &svc, "connect", map[string]any{
		"id":          nodeID,
		"dns_servers": []string{"223.5.5.5"},
	})
	// Allow background RunDiagnostics & health goroutines to run and ensure zero panics.
	time.Sleep(350 * time.Millisecond)

	st := mustCall(t, &svc, "status", nil)
	if st["connected"] != true || st["transport"] != "txwarp" {
		t.Fatalf("unexpected connected status: %+v", st)
	}
	mustCall(t, &svc, "migrate_network", nil)
	time.Sleep(150 * time.Millisecond)
	mustCall(t, &svc, "disconnect", nil)
}
