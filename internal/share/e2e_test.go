package share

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
	"strconv"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"github.com/xtls/reality"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func randToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func tcpEchoServer(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return l.Addr().String()
}

func udpEchoServer(t *testing.T) string {
	t.Helper()
	pc, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestParseAndRoundTripAllFiveSchemes(t *testing.T) {
	dir := t.TempDir()
	certPEM, _, err := pki.SelfSigned([]string{"bing.com"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pinHex := config.CertPinSHA256(leaf)

	_, warpPub, _ := warp.GenerateKeyPair()
	_, rPub, _ := vless.GenerateRealityKeyPair()
	rSID := vless.GenerateShortID()
	tok := randToken(t)
	uid := vless.GenerateUUID()

	links := []Link{
		{
			Protocol:           WarpScheme,
			Name:               "节点 TXWarp",
			Host:               "203.0.113.10",
			Port:               10001,
			Token:              tok,
			WarpPublicKey:      warpPub,
			RealityPublicKey:   rPub,
			RealityShortID:     rSID,
			ServerName:         "itunes.apple.com",
			RealityFingerprint: "chrome",
		},
		{
			Protocol:           VLESSScheme,
			Name:               "节点 VLESS",
			Host:               "203.0.113.10",
			Port:               443,
			Token:              uid,
			RealityPublicKey:   rPub,
			RealityShortID:     rSID,
			ServerName:         "itunes.apple.com",
			RealityFingerprint: "chrome",
			VLESSFlow:          vless.FlowVision,
		},
		{
			Protocol:     Hy2Scheme,
			Name:         "节点 Hy2",
			Host:         "203.0.113.10",
			Port:         10002,
			Token:        "hy2-secret-pass",
			ServerName:   "bing.com",
			CertPin:      pinHex,
			Insecure:     true,
			Obfs:         "salamander",
			ObfsPassword: "obfs-password",
		},
		{
			Protocol:     TUICScheme,
			Name:         "节点 TUIC",
			Host:         "203.0.113.10",
			Port:         10003,
			UUID:         uid,
			Token:        "tuic-secret-pass",
			ServerName:   "bing.com",
			ALPN:         "h3",
			UDPRelayMode: "native",
			CertPin:      pinHex,
			Insecure:     true,
		},
		{
			Protocol:   AnyTLSScheme,
			Name:       "节点 AnyTLS",
			Host:       "203.0.113.10",
			Port:       10004,
			Token:      "anytls-secret-pass",
			ServerName: "bing.com",
			CertPin:    pinHex,
			Insecure:   true,
		},
	}

	_ = dir
	for _, want := range links {
		raw := want.String()
		got, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%s) failed: %v", raw, err)
		}
		if got != want {
			t.Fatalf("round-trip mismatch for %s:\ngot:  %+v\nwant: %+v", want.Protocol, got, want)
		}
		if !HasSupportedScheme(raw) {
			t.Fatalf("HasSupportedScheme(%s) returned false", raw)
		}
	}

	// hy2:// 别名自动归一化为 hysteria2
	alias, err := Parse("hy2://pass@1.2.3.4:443/?sni=bing.com&pinSHA256=" + pinHex + "#alias")
	if err != nil || alias.NormalizedProtocol() != Hy2Scheme {
		t.Fatalf("hy2:// alias failed: %+v err=%v", alias, err)
	}

	// 旧版 txlite:// 必须明确拒绝
	if _, err := Parse("txlite://" + tok + "@1.2.3.4:443?sni=x.arpa&ech=AAAA&pin=BBBB#legacy"); err == nil {
		t.Fatal("expected removed txlite:// scheme to be rejected")
	}
	if HasSupportedScheme("txlite://foo@1.2.3.4:443#x") {
		t.Fatal("HasSupportedScheme should not accept removed txlite://")
	}
}

func TestMultiPortEndToEndProtocolsTCPAndUDP(t *testing.T) {
	echoTCP := tcpEchoServer(t)
	echoUDP := udpEchoServer(t)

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

	warpPort := freeTCPPort(t)
	vlessPort := freeTCPPort(t)
	hy2Port := freeUDPPort(t)
	tuicPort := freeUDPPort(t)
	anytlsPort := freeTCPPort(t)

	warpPriv, warpPub, _ := warp.GenerateKeyPair()
	warpTok := randToken(t)
	tuicUUID := vless.GenerateUUID()
	vlessUUID := vless.GenerateUUID()
	rPriv, rPub, _ := vless.GenerateRealityKeyPair()
	rSID := vless.GenerateShortID()
	const realitySNI = "itunes.apple.com"
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(realitySNI+":443 "+realitySNI+" "+alpn, []int{})
	}

	srv, err := server.New(config.Server{
		WarpListen:        net.JoinHostPort("127.0.0.1", strconv.Itoa(warpPort)),
		WarpPrivateKey:    warpPriv,
		Tokens:            []string{warpTok},
		VLESSListen:       net.JoinHostPort("127.0.0.1", strconv.Itoa(vlessPort)),
		RealityUUID:       vlessUUID,
		RealityPrivateKey: rPriv,
		RealityShortID:    rSID,
		RealityDest:       realitySNI + ":443",
		RealityNames:      []string{realitySNI},
		Hy2Listen:         net.JoinHostPort("127.0.0.1", strconv.Itoa(hy2Port)),
		Hy2Password:       "hy2-e2e-pass",
		TUICListen:        net.JoinHostPort("127.0.0.1", strconv.Itoa(tuicPort)),
		TUICUUID:          tuicUUID,
		TUICPassword:      "tuic-e2e-pass",
		AnyTLSListen:      net.JoinHostPort("127.0.0.1", strconv.Itoa(anytlsPort)),
		AnyTLSPassword:    "anytls-e2e-pass",
		CertFile:          certFile,
		KeyFile:           keyFile,
		AllowedPrivateTargets: []string{
			echoTCP,
			echoUDP,
			net.JoinHostPort("127.0.0.1", strconv.Itoa(anytlsPort)),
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

	// 等待 5 个端口就绪
	for i := 0; i < 60; i++ {
		if srv.WarpAddr() != nil && srv.VLESSAddr() != nil && srv.Hy2Addr() != nil && srv.TUICAddr() != nil && srv.AnyTLSAddr() != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	links := []Link{
		{Protocol: WarpScheme, Name: "E2E TXWarp", Host: "127.0.0.1", Port: warpPort, Token: warpTok, WarpPublicKey: warpPub},
		{Protocol: VLESSScheme, Name: "E2E VLESS", Host: "127.0.0.1", Port: vlessPort, Token: vlessUUID, RealityPublicKey: rPub, RealityShortID: rSID, ServerName: realitySNI, RealityFingerprint: "chrome", VLESSFlow: vless.FlowVision},
		{Protocol: Hy2Scheme, Name: "E2E Hy2", Host: "127.0.0.1", Port: hy2Port, Token: "hy2-e2e-pass", ServerName: "bing.com", CertPin: pinHex, Insecure: true},
		{Protocol: TUICScheme, Name: "E2E TUIC", Host: "127.0.0.1", Port: tuicPort, UUID: tuicUUID, Token: "tuic-e2e-pass", ServerName: "bing.com", ALPN: "h3", UDPRelayMode: "native", CertPin: pinHex, Insecure: true},
		{Protocol: AnyTLSScheme, Name: "E2E AnyTLS", Host: "127.0.0.1", Port: anytlsPort, Token: "anytls-e2e-pass", ServerName: "bing.com", CertPin: pinHex, Insecure: true},
	}

	for _, l := range links {
		l := l
		t.Run(l.Protocol, func(t *testing.T) {
			parsed, err := Parse(l.String())
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if !parsed.SupportsUDP() {
				t.Fatalf("expected %s to report SupportsUDP=true", l.Protocol)
			}
			m, err := client.New(parsed.Client("127.0.0.1"))
			if err != nil {
				t.Fatalf("client.New failed: %v", err)
			}
			defer m.Close()
			if !m.SupportsUDP() {
				t.Fatalf("expected Mux(%s).SupportsUDP=true", l.Protocol)
			}

			pctx, pcancel := context.WithTimeout(ctx, 8*time.Second)
			defer pcancel()

			if _, err := m.Probe(pctx); err != nil {
				t.Fatalf("Probe(%s) failed: %v", l.Protocol, err)
			}
			if _, err := m.CheckHealth(pctx); err != nil {
				t.Fatalf("CheckHealth(%s) failed: %v", l.Protocol, err)
			}

			// TCP 中继验证
			st, err := m.OpenTCP(pctx, echoTCP)
			if err != nil {
				t.Fatalf("OpenTCP(%s) failed: %v", l.Protocol, err)
			}
			payload := bytes.Repeat([]byte("multiport-tcp-ok-"), 128)
			if _, err := st.Write(payload); err != nil {
				st.Close()
				t.Fatalf("Write failed: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, payload) {
				st.Close()
				t.Fatalf("TCP echo mismatch (%s): err=%v", l.Protocol, err)
			}
			_ = st.Close()

			// 全部五协议均验证 UDP 端到端转发
			us, err := m.OpenUDP(pctx, echoUDP)
			if err != nil {
				t.Fatalf("OpenUDP(%s) failed: %v", l.Protocol, err)
			}
			msg := []byte("full-udp-echo-" + l.Protocol)
			if err := us.Send(msg); err != nil {
				us.Close()
				t.Fatalf("UDP Send failed: %v", err)
			}
			reply, err := us.Receive(pctx)
			us.Close()
			if err != nil || !bytes.Equal(reply, msg) {
				t.Fatalf("UDP echo mismatch (%s): got=%q err=%v", l.Protocol, reply, err)
			}
		})
	}

	// 验证链式代理（TXWarp 前置 -> AnyTLS 落地）同样完整支持 UDP 转发
	t.Run("chained_warp_to_anytls_udp", func(t *testing.T) {
		frontMux, err := client.New(links[0].Client("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		landingCfg := links[4].Client("127.0.0.1")
		landingCfg.Chained = true
		landingMux, err := client.New(landingCfg)
		if err != nil {
			frontMux.Close()
			t.Fatal(err)
		}
		landingMux.SetUpstream(frontMux)
		defer landingMux.Close()
		if !landingMux.SupportsUDP() {
			t.Fatal("expected chained AnyTLS landing mux to support UDP")
		}
		pctx, pcancel := context.WithTimeout(ctx, 8*time.Second)
		defer pcancel()
		us, err := landingMux.OpenUDP(pctx, echoUDP)
		if err != nil {
			t.Fatalf("chained OpenUDP failed: %v", err)
		}
		defer us.Close()
		msg := []byte("chained-udp-ok")
		if err := us.Send(msg); err != nil {
			t.Fatalf("chained UDP Send failed: %v", err)
		}
		got, err := us.Receive(pctx)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("chained UDP Receive mismatch: got=%q err=%v", got, err)
		}
	})
}
