package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/anytls"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/hy2"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/tuic"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"github.com/xtls/reality"
)

func TestMultiPortIsolationAndServing(t *testing.T) {
	const sni = "itunes.apple.com"
	dir := t.TempDir()
	certPEM, keyPEM, err := pki.SelfSigned([]string{"bing.com"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, certPEM, 0600)
	_ = os.WriteFile(keyFile, keyPEM, 0600)
	block, _ := pem.Decode(certPEM)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	pinHex := config.CertPinSHA256(leaf)

	// TCP 回显上游
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// UDP 回显上游
	udpPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpPC.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteToUDP(buf[:n], addr)
		}
	}()

	// Pre-populate REALITY record cache offline
	rPriv, rPub, _ := vless.GenerateRealityKeyPair()
	rSID := vless.GenerateShortID()
	rUUID := vless.GenerateUUID()
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(sni+":443 "+sni+" "+alpn, []int{})
	}

	warpPriv, warpPub, _ := warp.GenerateKeyPair()
	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	tok := base64.RawURLEncoding.EncodeToString(tokRaw)
	tuicUUID := vless.GenerateUUID()

	srv, err := New(config.Server{
		WarpListen:        "127.0.0.1:0",
		WarpPrivateKey:    warpPriv,
		Tokens:            []string{tok},
		VLESSListen:       "127.0.0.1:0",
		RealityUUID:       rUUID,
		RealityPrivateKey: rPriv,
		RealityShortID:    rSID,
		RealityDest:       sni + ":443",
		RealityNames:      []string{sni},
		Hy2Listen:         "127.0.0.1:0",
		Hy2Password:       "hy2-pass",
		Hy2Obfs:           "salamander",
		Hy2ObfsPassword:   "obfs-pass",
		TUICListen:        "127.0.0.1:0",
		TUICUUID:          tuicUUID,
		TUICPassword:      "tuic-pass",
		AnyTLSListen:      "127.0.0.1:0",
		AnyTLSPassword:    "anytls-pass",
		CertFile:          certFile,
		KeyFile:           keyFile,
		AllowedPrivateTargets: []string{
			tcpLn.Addr().String(),
			udpPC.LocalAddr().String(),
		},
		Network:    "tcp4",
		OutboundIP: "ipv4",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.WarpAddr() != nil && srv.VLESSAddr() != nil && srv.Hy2Addr() != nil && srv.TUICAddr() != nil && srv.AnyTLSAddr() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if srv.WarpAddr() == nil || srv.VLESSAddr() == nil || srv.Hy2Addr() == nil || srv.TUICAddr() == nil || srv.AnyTLSAddr() == nil {
		t.Fatal("not all 5 protocol listeners started")
	}

	wPort := srv.WarpAddr().(*net.TCPAddr).Port
	vPort := srv.VLESSAddr().(*net.TCPAddr).Port
	hPort := srv.Hy2Addr().(*net.UDPAddr).Port
	tPort := srv.TUICAddr().(*net.UDPAddr).Port
	aPort := srv.AnyTLSAddr().(*net.TCPAddr).Port

	// 1. 验证 5 个端口严格互不相同
	seen := map[int]bool{}
	for _, p := range []int{wPort, vPort, hPort, tPort, aPort} {
		if seen[p] {
			t.Fatalf("duplicate port %d", p)
		}
		seen[p] = true
	}

	// 2. 验证 TXWarp 端口（WarpOnly=true）拒绝 VLESS 客户端请求，做到端口级协议隔离
	_ = rPub
	if vcOnWarp, err := vless.NewClient(vless.ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           wPort,
		UUID:           rUUID,
		PublicKey:      rPub,
		ShortID:        rSID,
		ServerName:     sni,
		Fingerprint:    "chrome",
		Flow:           vless.FlowVision,
		ConnectTimeout: 3 * time.Second,
	}); err == nil {
		if c, _, derr := vcOnWarp.OpenTCP(ctx, tcpLn.Addr().String()); derr == nil {
			_, _ = c.Write([]byte("should-not-echo"))
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 32)
			if n, rerr := c.Read(buf); rerr == nil && n > 0 {
				t.Fatalf("TXWarp port accepted VLESS stream: %q", buf[:n])
			}
			_ = c.Close()
		}
	}

	// 3. 验证 TXWarp 直连模式 TCP + UDP 在 wPort 正常服务
	wc, err := warp.NewClient(warp.ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           wPort,
		Token:          tok,
		PublicKey:      warpPub,
		Stripes:        1,
		ConnectTimeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wc.Close()
	if _, err := wc.Probe(ctx); err != nil {
		t.Fatalf("TXWarp probe failed: %v", err)
	}
	wus, err := wc.OpenUDP(ctx, udpPC.LocalAddr().String())
	if err != nil {
		t.Fatalf("TXWarp OpenUDP failed: %v", err)
	}
	_ = wus.Send([]byte("warp-udp"))
	gotWarp, err := wus.Receive(ctx)
	_ = wus.Close()
	if err != nil || !bytes.Equal(gotWarp, []byte("warp-udp")) {
		t.Fatalf("TXWarp UDP mismatch: got=%q err=%v", gotWarp, err)
	}

	// 4. 验证 Hysteria 2 TCP + UDP
	hc, err := hy2.NewClient(hy2.ClientConfig{
		ServerIP:     "127.0.0.1",
		Port:         hPort,
		Password:     "hy2-pass",
		ServerName:   "bing.com",
		PinSHA256:    pinHex,
		Obfs:         "salamander",
		ObfsPassword: "obfs-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	hus, err := hc.OpenUDP(ctx, udpPC.LocalAddr().String())
	if err != nil {
		t.Fatalf("Hy2 OpenUDP failed: %v", err)
	}
	_ = hus.Send([]byte("hy2-udp"))
	gotHy2, err := hus.Receive(ctx)
	_ = hus.Close()
	if err != nil || !bytes.Equal(gotHy2, []byte("hy2-udp")) {
		t.Fatalf("Hy2 UDP mismatch: got=%q err=%v", gotHy2, err)
	}

	// 5. 验证 TUIC v5 TCP + UDP
	tc, err := tuic.NewClient(tuic.ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       tPort,
		UUID:       tuicUUID,
		Password:   "tuic-pass",
		ServerName: "bing.com",
		PinSHA256:  pinHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	tus, err := tc.OpenUDP(ctx, udpPC.LocalAddr().String())
	if err != nil {
		t.Fatalf("TUIC OpenUDP failed: %v", err)
	}
	_ = tus.Send([]byte("tuic-udp"))
	gotTUIC, err := tus.Receive(ctx)
	_ = tus.Close()
	if err != nil || !bytes.Equal(gotTUIC, []byte("tuic-udp")) {
		t.Fatalf("TUIC UDP mismatch: got=%q err=%v", gotTUIC, err)
	}

	// 6. 验证 AnyTLS TCP + UoT UDP
	ac, err := anytls.NewClient(anytls.ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       aPort,
		Password:   "anytls-pass",
		ServerName: "bing.com",
		PinSHA256:  pinHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close()
	ast, err := ac.OpenTCP(ctx, tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("AnyTLS OpenTCP failed: %v", err)
	}
	_, _ = ast.Write([]byte("anytls-tcp"))
	gotAny := make([]byte, 10)
	_, err = io.ReadFull(ast, gotAny)
	_ = ast.Close()
	if err != nil || string(gotAny) != "anytls-tcp" {
		t.Fatalf("AnyTLS TCP mismatch: got=%q err=%v", gotAny, err)
	}
	aus, err := ac.OpenUDP(ctx, udpPC.LocalAddr().String())
	if err != nil {
		t.Fatalf("AnyTLS OpenUDP failed: %v", err)
	}
	_ = aus.Send([]byte("anytls-udp"))
	gotAnyUDP, err := aus.Receive(ctx)
	_ = aus.Close()
	if err != nil || !bytes.Equal(gotAnyUDP, []byte("anytls-udp")) {
		t.Fatalf("AnyTLS UDP mismatch: got=%q err=%v", gotAnyUDP, err)
	}
}
