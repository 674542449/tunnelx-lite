package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
	"github.com/xtls/reality"
	utls "github.com/xtls/utls"
)

func TestSamePortSNIDemuxTxliteAndRealityCoexist(t *testing.T) {
	const realitySNI = "itunes.apple.com"
	dir := t.TempDir()

	// 1. 生成 txlite 证书与 ECH 密钥
	innerName := "edge-test.txlite.invalid"
	pubName := "gw-test.txlite.invalid"
	certPEM, keyPEM, err := pki.SelfSigned([]string{innerName, pubName}, 1)
	if err != nil {
		t.Fatal(err)
	}
	echKey, _, err := pki.ECH(pubName)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	echPath := filepath.Join(dir, "ech.json")
	_ = os.WriteFile(certPath, certPEM, 0600)
	_ = os.WriteFile(keyPath, keyPEM, 0600)
	echRaw, _ := json.Marshal(echKey)
	_ = os.WriteFile(echPath, echRaw, 0600)

	// 2. 启动本地模拟伪装站点（TLS 1.3）
	dKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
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
				buf := make([]byte, 256)
				if n, err := conn.Read(buf); err == nil && n > 0 {
					_, _ = conn.Write([]byte("FALLBACK_SITE_OK"))
				}
			}(c)
		}
	}()
	destAddr := destLn.Addr().String()
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+realitySNI+" "+alpn, []int{})
	}

	// 3. 启动一个本地目标 echo 服务，同时验证私网放行与关闭时的私网拦截
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	// 分配一个空闲 TCP 端口给主 server.Server（Vision + REALITY 共用同一端口）
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sharedAddr := probeLn.Addr().String()
	probeLn.Close()

	uidStr := vless.GenerateUUID()
	uidBytes, _ := vless.ParseUUID(uidStr)
	privB64, pubB64, err := vless.GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sid := vless.GenerateShortID()
	tok := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	warpPriv, warpPub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(config.Server{
		Listen:                sharedAddr,
		CertFile:              certPath,
		KeyFile:               keyPath,
		ECHKeyFile:            echPath,
		InnerName:             innerName,
		InnerCertFile:         certPath,
		InnerKeyFile:          keyPath,
		WarpPrivateKey:        warpPriv,
		Tokens:                []string{tok},
		OutboundIP:            "ipv4",
		AllowedPrivateTargets: []string{echoLn.Addr().String()},
		RealityUUID:           uidStr,
		RealityPrivateKey:     privB64,
		RealityShortID:        sid,
		RealityDest:           destAddr,
		RealityNames:          []string{realitySNI},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	// 等待监听就绪
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", sharedAddr, 100*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 验证 A：原 txlite HTTPS /health 在共用端口正常工作
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: innerName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	req, _ := http.NewRequest("GET", "https://"+sharedAddr+"/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("txlite /health on shared port failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(`"status":"ok"`)) {
		t.Fatalf("txlite /health unexpected response %d %q", resp.StatusCode, body)
	}

	// 验证 B：iOS VLESS + REALITY + Vision 在同一个端口正常工作并累计共享流量
	raw, err := net.DialTimeout("tcp", sharedAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	pubRaw, _ := base64.RawURLEncoding.DecodeString(pubB64)
	serverPub, _ := ecdh.X25519().NewPublicKey(pubRaw)
	shortID, _ := vless.ParseShortID(sid)

	uConn := utls.UClient(raw, &utls.Config{ServerName: realitySNI, InsecureSkipVerify: true}, utls.HelloIOS_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:71], hello.SessionId)
	ks := uConn.HandshakeState.State13.KeyShareKeys
	privKey := ks.Ecdhe
	if privKey == nil {
		privKey = ks.MlkemEcdhe
	}
	shared, err := privKey.ECDH(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 16)
	plain[0], plain[1], plain[2] = 1, 8, 24
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])
	blk, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(blk)
	aead.Seal(hello.SessionId[:0], hello.Random[20:32], plain, hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("REALITY handshake on shared port failed: %v", err)
	}

	msg := []byte("COEXIST_PORT_OK")
	var vblk bytes.Buffer
	vblk.Write(uidBytes[:])
	vblk.Write([]byte{0x01, 0, byte(len(msg)), 0, 8})
	vblk.Write(msg)
	vblk.Write(make([]byte, 8))
	if err := vless.WriteRequest(uConn, vless.Request{
		UUID:    uidBytes,
		Flow:    vless.FlowVision,
		Command: vless.CommandTCP,
		Host:    "127.0.0.1",
		Port:    echoPort,
	}, vblk.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := vless.ReadResponse(uConn); err != nil {
		t.Fatalf("VLESS ReadResponse on shared port failed: %v", err)
	}
	var vh [21]byte
	if _, err := io.ReadFull(uConn, vh[:]); err != nil {
		t.Fatal(err)
	}
	cLen := int(binary.BigEndian.Uint16(vh[17:19]))
	got := make([]byte, cLen)
	if _, err := io.ReadFull(uConn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("shared port VLESS echo got %q want %q", got, msg)
	}
	if srv.Uploaded.Load() == 0 || srv.Downloaded.Load() == 0 {
		t.Fatalf("shared server counters not updated: up=%d down=%d", srv.Uploaded.Load(), srv.Downloaded.Load())
	}

	// 验证 C：同一端口上携带 REALITY SNI 但无凭证的探测器透明回落至伪装网站
	probe, err := tls.Dial("tcp", sharedAddr, &tls.Config{ServerName: realitySNI, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("fallback probe failed: %v", err)
	}
	defer probe.Close()
	_, _ = probe.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	pbuf := make([]byte, 64)
	n, err := probe.Read(pbuf)
	if err != nil || string(pbuf[:n]) != "FALLBACK_SITE_OK" {
		t.Fatalf("fallback probe got %q err=%v", string(pbuf[:n]), err)
	}

	// 验证 D：跨 2 条 TLS Handshake 记录分片发送 ClientHello 的主动探测器同样被正确识别 SNI 并透明回落至伪装网站（绝不暴露 txlite 自签证书）
	fragRaw, err := net.DialTimeout("tcp", sharedAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer fragRaw.Close()
	fragTLS := tls.Client(&fragmentedWriteConn{Conn: fragRaw, splitAt: 24}, &tls.Config{
		ServerName:         realitySNI,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := fragTLS.Handshake(); err != nil {
		t.Fatalf("fragmented ClientHello fallback handshake failed: %v", err)
	}
	defer fragTLS.Close()
	if gotCN := fragTLS.ConnectionState().PeerCertificates[0].Subject.CommonName; gotCN != realitySNI {
		t.Fatalf("fragmented ClientHello exposed wrong certificate CN=%q, want fallback %q", gotCN, realitySNI)
	}
	_, _ = fragTLS.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	n, err = fragTLS.Read(pbuf)
	if err != nil || string(pbuf[:n]) != "FALLBACK_SITE_OK" {
		t.Fatalf("fragmented fallback read got %q err=%v", string(pbuf[:n]), err)
	}

	// 验证 E：自研 TXWarp（txwarp://）在同一单端口零魔数并发无损工作（三协议单端口共存）
	_, sharedPortStr, _ := net.SplitHostPort(sharedAddr)
	var sharedPort int
	for _, ch := range sharedPortStr {
		sharedPort = sharedPort*10 + int(ch-'0')
	}
	wm, err := client.New(config.Client{
		Protocol:       "txwarp",
		ServerIP:       "127.0.0.1",
		Port:           sharedPort,
		Token:          tok,
		Transport:      "warp",
		WarpPublicKey:  warpPub,
		ConnectTimeout: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wm.Close()
	wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wcancel()
	if _, err := wm.ProbeWarp(wctx); err != nil {
		t.Fatalf("TXWarp ProbeWarp on shared port failed: %v", err)
	}
	wst, err := wm.OpenTCP(wctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("TXWarp OpenTCP on shared port failed: %v", err)
	}
	defer wst.Close()
	wmsg := []byte("TXWARP_SAME_PORT_COEXIST_OK")
	if _, err := wst.Write(wmsg); err != nil {
		t.Fatal(err)
	}
	wgot := make([]byte, len(wmsg))
	if _, err := io.ReadFull(wst, wgot); err != nil || !bytes.Equal(wgot, wmsg) {
		t.Fatalf("TXWarp echo on shared port got %q err=%v", wgot, err)
	}

	// 验证 F：明文 HTTP 探针、未知版本 TLS 探针（走完 TXWarp 88B 预读鉴权）与随机二进制乱码探针均零破坏回落给 HTTPS 主站，绝不泄露任何 TXWarp 响应
	httpProbe, err := net.DialTimeout("tcp", sharedAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer httpProbe.Close()
	_ = httpProbe.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = httpProbe.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Probe/1.0\r\n\r\n"))
	hResp, _ := io.ReadAll(httpProbe)
	if !bytes.Contains(hResp, []byte("Client sent an HTTP request to an HTTPS server")) {
		t.Fatalf("cleartext HTTP probe got unexpected response %q", hResp)
	}

	// 构造不命中快速前缀、强制经过 TXWarp TryHandleConn(88B Peek) 的异常版本 TLS 记录，验证 100% 字节无损回落给 Go TLS 服务并返回标准 TLS Alert (0x15)
	badTLSProbe, err := net.DialTimeout("tcp", sharedAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer badTLSProbe.Close()
	_ = badTLSProbe.SetDeadline(time.Now().Add(3 * time.Second))
	badTLS := make([]byte, 120)
	_, _ = rand.Read(badTLS)
	badTLS[0], badTLS[1], badTLS[2], badTLS[3], badTLS[4] = 0x16, 0x05, 0x01, 0x00, 115
	_, _ = badTLSProbe.Write(badTLS)
	alertResp, _ := io.ReadAll(badTLSProbe)
	if len(alertResp) < 5 || alertResp[0] != 0x15 {
		t.Fatalf("expected cover HTTPS server TLS alert (0x15) after TXWarp non-destructive fallback, got %x", alertResp)
	}

	// 纯随机 256B 二进制探针：验证绝不回写任何 TXWarp ServerInit 字节且被主站立即关闭（不挂起）
	randStart := time.Now()
	randProbe, err := net.DialTimeout("tcp", sharedAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer randProbe.Close()
	_ = randProbe.SetDeadline(time.Now().Add(3 * time.Second))
	garbage := make([]byte, 256)
	_, _ = rand.Read(garbage)
	garbage[0], garbage[1] = 0x9a, 0xbc
	_, _ = randProbe.Write(garbage)
	gResp, _ := io.ReadAll(randProbe)
	if len(gResp) != 0 || time.Since(randStart) > 2*time.Second {
		t.Fatalf("random binary probe leaked %d bytes or hung (%v)", len(gResp), time.Since(randStart))
	}

	// 验证 G：TXWarp over REALITY（txwarp:// 携带 rpbk/sni/sid）在同一端口通过 REALITY 握手接入并零额外拨号复用探活
	wrm, err := client.New(config.Client{
		Protocol:           "txwarp",
		ServerName:         realitySNI,
		ServerIP:           "127.0.0.1",
		Port:               sharedPort,
		Token:              tok,
		Transport:          "warp",
		WarpPublicKey:      warpPub,
		RealityPublicKey:   pubB64,
		RealityShortID:     sid,
		RealityFingerprint: "chrome",
		ConnectTimeout:     5,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wrm.Close()
	wrCtx, wrCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wrCancel()
	if err := wrm.EnsureWarpSession(wrCtx); err != nil {
		t.Fatalf("TXWarp over REALITY EnsureWarpSession failed: %v", err)
	}
	wrSt, err := wrm.OpenTCPFast(wrCtx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("TXWarp over REALITY OpenTCPFast failed: %v", err)
	}
	defer wrSt.Close()
	wrMsg := []byte("TXWARP_OVER_REALITY_OK")
	if _, err := wrSt.Write(wrMsg); err != nil {
		t.Fatal(err)
	}
	wrGot := make([]byte, len(wrMsg))
	if _, err := io.ReadFull(wrSt, wrGot); err != nil || !bytes.Equal(wrGot, wrMsg) {
		t.Fatalf("TXWarp over REALITY echo got %q err=%v", wrGot, err)
	}
	dialsBefore := wrm.Stats.WarpDials.Load()
	for i := 0; i < 3; i++ {
		if _, err := wrm.CheckWarpHealth(wrCtx); err != nil {
			t.Fatalf("TXWarp over REALITY CheckWarpHealth(%d) failed: %v", i, err)
		}
	}
	if wrm.Stats.WarpDials.Load() != dialsBefore {
		t.Fatalf("CheckWarpHealth triggered unexpected new dial: %d -> %d", dialsBefore, wrm.Stats.WarpDials.Load())
	}
}

// fragmentedWriteConn 将首条 TLS ClientHello 记录（0x16）拆成两条合法的 TLS Handshake 记录分片发送，用于验证防分片绕过嗅探。
type fragmentedWriteConn struct {
	net.Conn
	splitAt int
	done    bool
}

func (f *fragmentedWriteConn) Write(b []byte) (int, error) {
	if !f.done && len(b) > 5+f.splitAt && b[0] == 0x16 && b[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		if 5+recLen == len(b) && recLen > f.splitAt {
			f.done = true
			part1 := b[5 : 5+f.splitAt]
			part2 := b[5+f.splitAt:]
			rec1 := append([]byte{b[0], b[1], b[2], byte(len(part1) >> 8), byte(len(part1))}, part1...)
			rec2 := append([]byte{b[0], b[1], b[2], byte(len(part2) >> 8), byte(len(part2))}, part2...)
			if _, err := f.Conn.Write(rec1); err != nil {
				return 0, err
			}
			time.Sleep(15 * time.Millisecond)
			if _, err := f.Conn.Write(rec2); err != nil {
				return 0, err
			}
			return len(b), nil
		}
	}
	return f.Conn.Write(b)
}
