package vless

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/reality"
	utls "github.com/xtls/utls"
)

func selfSignedTLSConfig(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
}

type loopbackDialer struct {
	dnsTCPPort string
}

func (loopbackDialer) ResolveTarget(_ context.Context, host, target string) ([]net.IP, int) {
	if target == "127.0.0.1:9" {
		return nil, 403
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, 0
	}
	return []net.IP{net.ParseIP("127.0.0.1")}, 0
}

func (l loopbackDialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	if port == "53" && l.dnsTCPPort != "" {
		port = l.dnsTCPPort
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext(ctx, "tcp4", net.JoinHostPort(ips[0].String(), port))
}

func (loopbackDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

func (loopbackDialer) ListenTargetUDP() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", nil)
}

// dialRealityTestClient 使用标准 uTLS 构建完整 REALITY 客户端握手（支持 Chrome PQ 与 iOS X25519），
// 与 Xray-core / Shadowrocket 协议完全一致。
func dialRealityTestClient(t *testing.T, addr, sni, pubB64, sidHex string, helloID utls.ClientHelloID) (*utls.UConn, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	pubRaw, err := decodeB64Flexible(pubB64)
	if err != nil {
		raw.Close()
		return nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		raw.Close()
		return nil, err
	}
	shortID, err := ParseShortID(sidHex)
	if err != nil {
		raw.Close()
		return nil, err
	}

	var authKey []byte
	uConn := utls.UClient(raw, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("empty server cert")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			edPub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errors.New("server cert is not REALITY Ed25519 temp cert")
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(edPub)
			if !hmac.Equal(mac.Sum(nil), cert.Signature) {
				return errors.New("invalid reality cert hmac")
			}
			return nil
		},
	}, helloID)
	if err := uConn.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, err
	}
	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:71], hello.SessionId)

	// 与 reality/tls.go 一致：优先独立 X25519 KeyShare，否则取 X25519MLKEM768 中的 X25519 分量
	ks := uConn.HandshakeState.State13.KeyShareKeys
	var privKey *ecdh.PrivateKey
	if ks != nil && ks.Ecdhe != nil && ks.Ecdhe.Curve() == ecdh.X25519() {
		privKey = ks.Ecdhe
	} else if ks != nil && ks.MlkemEcdhe != nil && ks.MlkemEcdhe.Curve() == ecdh.X25519() {
		privKey = ks.MlkemEcdhe
	}
	if privKey == nil {
		raw.Close()
		return nil, errors.New("no x25519 keyshare found in utls ClientHello")
	}
	shared, err := privKey.ECDH(serverPub)
	if err != nil {
		raw.Close()
		return nil, err
	}
	authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		raw.Close()
		return nil, err
	}

	// 填充 16 字节明文: ClientVer(3) + 0 + UnixTime(4) + ShortId(8)，用 AES-GCM 加密写入 SessionId(32)
	plain := make([]byte, 16)
	plain[0], plain[1], plain[2] = 1, 8, 24
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], shortID[:])

	block, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(block)
	aead.Seal(hello.SessionId[:0], hello.Random[20:32], plain, hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uConn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return uConn, nil
}

func TestKeyAndShareURL(t *testing.T) {
	id := GenerateUUID()
	u, err := ParseUUID(id)
	if err != nil || u == ([16]byte{}) {
		t.Fatalf("ParseUUID(%q) failed: %v", id, err)
	}
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	derivedPub, err := RealityPublicKey(priv)
	if err != nil || derivedPub != pub {
		t.Fatalf("derived pub %q != %q (%v)", derivedPub, pub, err)
	}
	sid := GenerateShortID()
	if _, err := ParseShortID(sid); err != nil {
		t.Fatalf("ParseShortID(%q): %v", sid, err)
	}
	if _, err := ParseShortID("abc"); err == nil {
		t.Fatal("odd-length short id should fail")
	}
	if got, err := NormalizeSNI("https://iTunes.Apple.com:443/"); err != nil || got != "itunes.apple.com" {
		t.Fatalf("NormalizeSNI got %q err %v", got, err)
	}
	if _, err := NormalizeSNI("1.2.3.4"); err == nil {
		t.Fatal("IP should not be allowed as REALITY SNI")
	}
	link := ShareURL(id, "203.0.113.5", 443, DefaultRealitySNI, pub, sid, "节点 iOS")
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "vless" || parsed.User.Username() != id || parsed.Host != "203.0.113.5:443" {
		t.Fatalf("invalid share url %q: %v", link, err)
	}
	q := parsed.Query()
	if q.Get("security") != "reality" || q.Get("flow") != FlowVision || q.Get("pbk") != pub || q.Get("sid") != sid || q.Get("sni") != DefaultRealitySNI {
		t.Fatalf("missing query params in %q", link)
	}
	if q.Get("udp") == "0" {
		t.Fatalf("expected VLESS share url not to disable UDP: %q", link)
	}
}

func TestProtocolRoundTrip(t *testing.T) {
	uid, _ := ParseUUID(GenerateUUID())
	cases := []Request{
		{UUID: uid, Flow: FlowVision, Command: CommandTCP, Host: "1.1.1.1", Port: 443},
		{UUID: uid, Flow: FlowVision, Command: CommandTCP, Host: "example.com", Port: 8443},
		{UUID: uid, Flow: "", Command: CommandUDP, Host: "2001:db8::1", Port: 53},
		{UUID: uid, Flow: FlowVision, Command: CommandMux},
	}
	for _, want := range cases {
		var buf bytes.Buffer
		if err := WriteRequest(&buf, want, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRequest(&buf)
		if err != nil {
			t.Fatalf("ReadRequest failed: %v", err)
		}
		if got.UUID != want.UUID || got.Flow != want.Flow || got.Command != want.Command || got.Host != want.Host || got.Port != want.Port {
			t.Fatalf("got %+v want %+v", got, want)
		}
		rest, _ := io.ReadAll(&buf)
		if string(rest) != "hello" {
			t.Fatalf("trailing payload = %q", rest)
		}
	}
}

func TestVisionPlainTCPAndTLS13DirectSplice(t *testing.T) {
	uid, _ := ParseUUID(GenerateUUID())
	outerTLS := selfSignedTLSConfig(t, "outer.test")
	innerTLS := selfSignedTLSConfig(t, "inner.test")

	// 建立外层 *tls.Conn TCP 回路，再在两端包装 VisionConn 验证真实内层 TLS 1.3 直通剥离
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvVCCh := make(chan *VisionConn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(raw, outerTLS)
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return
		}
		vc, err := NewVisionConn(tc, tc, uid)
		if err != nil {
			raw.Close()
			return
		}
		srvVCCh <- vc
	}()

	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cliOuter := tls.Client(cliRaw, &tls.Config{ServerName: "outer.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := cliOuter.Handshake(); err != nil {
		t.Fatal(err)
	}
	cliVC, err := NewVisionConn(cliOuter, cliOuter, uid)
	if err != nil {
		t.Fatal(err)
	}
	srvVC := <-srvVCCh
	defer cliVC.Close()
	defer srvVC.Close()

	// 在 VisionConn 内部跑完整的内层 TLS 1.3 双向 256 KiB 数据传输
	payload := make([]byte, 256<<10)
	_, _ = rand.Read(payload)

	var wg sync.WaitGroup
	wg.Add(1)
	errCh := make(chan error, 1)
	go func() {
		defer wg.Done()
		innerSrv := tls.Server(srvVC, innerTLS)
		if err := innerSrv.Handshake(); err != nil {
			errCh <- err
			return
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(innerSrv, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, payload) {
			errCh <- errors.New("server payload mismatch")
			return
		}
		if _, err := innerSrv.Write(got); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	innerCli := tls.Client(cliVC, &tls.Config{ServerName: "inner.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := innerCli.Handshake(); err != nil {
		t.Fatalf("inner TLS 1.3 handshake over Vision failed: %v", err)
	}
	if _, err := innerCli.Write(payload); err != nil {
		t.Fatalf("inner write failed: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(innerCli, echo); err != nil {
		t.Fatalf("inner read failed: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("echoed 256KiB inner TLS 1.3 payload mismatch")
	}
	wg.Wait()
	if err := <-errCh; err != nil {
		t.Fatalf("inner server error: %v", err)
	}
	if !cliVC.IsReadDirect() || !cliVC.IsWriteDirect() || !srvVC.IsReadDirect() || !srvVC.IsWriteDirect() {
		t.Fatalf("expected Vision direct splice on both ends: cli(r=%v,w=%v) srv(r=%v,w=%v)",
			cliVC.IsReadDirect(), cliVC.IsWriteDirect(), srvVC.IsReadDirect(), srvVC.IsWriteDirect())
	}
}

func TestEndToEndRealityVisionTCPUDPAndFallback(t *testing.T) {
	const sni = "itunes.apple.com"

	// 1. 启动本地模拟真实伪装网站（支持 TLS 1.3，供 REALITY 握手借壳与非法探测透明回落）
	destTLS := selfSignedTLSConfig(t, sni)
	destLn, err := tls.Listen("tcp", "127.0.0.1:0", destTLS)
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
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write([]byte("MOCK_REAL_DEST_OK"))
				}
			}(c)
		}
	}()

	// 预置 offline PostHandshakeRecordsLens，避免单测等待外部探测
	destAddr := destLn.Addr().String()
	for _, alpn := range []string{"0", "1", "2"} {
		reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+sni+" "+alpn, []int{})
	}

	// 2. 启动目标上游 TCP Echo（带内层 TLS 1.3）和 UDP Echo
	innerTLS := selfSignedTLSConfig(t, "target.test")
	upTCPLn, err := tls.Listen("tcp", "127.0.0.1:0", innerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer upTCPLn.Close()
	go func() {
		for {
			c, err := upTCPLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	upTCPPort := uint16(upTCPLn.Addr().(*net.TCPAddr).Port)

	upUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer upUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := upUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = upUDP.WriteToUDP(append([]byte("UDP:"), buf[:n]...), raddr)
		}
	}()
	upUDPPort := uint16(upUDP.LocalAddr().(*net.UDPAddr).Port)

	// 3. 创建 VLESS + REALITY 服务端
	uidStr := GenerateUUID()
	uidBytes, _ := ParseUUID(uidStr)
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sid := GenerateShortID()

	srv, err := NewServer(ServerConfig{
		UUID:        uidStr,
		PrivateKey:  priv,
		ShortID:     sid,
		Dest:        destAddr,
		ServerNames: []string{sni},
		Dialer:      loopbackDialer{},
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
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.HandleConn(ctx, c)
		}
	}()

	// 4. 真实 TCP + Vision (Chrome PQ & iOS X25519) 完整收发校验
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		for {
			c, err := plainLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	plainPort := uint16(plainLn.Addr().(*net.TCPAddr).Port)

	for _, tc := range []struct {
		name  string
		hello utls.ClientHelloID
	}{
		{"Chrome_PQ", utls.HelloChrome_Auto},
		{"iOS_X25519", utls.HelloIOS_Auto},
	} {
		t.Run(tc.name+"_Vision_Echo", func(t *testing.T) {
			rc, err := dialRealityTestClient(t, ln.Addr().String(), sni, pub, sid, tc.hello)
			if err != nil {
				t.Fatalf("REALITY handshake (%s) failed: %v", tc.name, err)
			}
			defer rc.Close()

			want := []byte("REALITY_VISION_ECHO_" + tc.name)
			var firstBlock bytes.Buffer
			firstBlock.Write(uidBytes[:])
			firstBlock.Write([]byte{visionCmdEnd, 0, byte(len(want)), 0, 24})
			firstBlock.Write(want)
			firstBlock.Write(make([]byte, 24))

			if err := WriteRequest(rc, Request{
				UUID:    uidBytes,
				Flow:    FlowVision,
				Command: CommandTCP,
				Host:    "127.0.0.1",
				Port:    plainPort,
			}, firstBlock.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := ReadResponse(rc); err != nil {
				t.Fatalf("ReadResponse failed: %v", err)
			}
			// 解析服务端返回的 Vision 首块：[UUID(16)][cmd(1)][contentLen(2)][padLen(2)][content][pad]
			var hdr [21]byte
			if _, err := io.ReadFull(rc, hdr[:]); err != nil {
				t.Fatalf("read server vision header: %v", err)
			}
			if !bytes.Equal(hdr[:16], uidBytes[:]) {
				t.Fatal("server vision response missing UUID prefix")
			}
			cLen := int(binary.BigEndian.Uint16(hdr[17:19]))
			pLen := int(binary.BigEndian.Uint16(hdr[19:21]))
			got := make([]byte, cLen)
			if _, err := io.ReadFull(rc, got); err != nil {
				t.Fatal(err)
			}
			if pLen > 0 {
				_, _ = io.CopyN(io.Discard, rc, int64(pLen))
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("got %q want %q", got, want)
			}
		})
	}

	// 5. 测试 VLESS UDP (cmd=2) 与客户端 OpenUDP
	t.Run("REALITY_UDP_cmd2", func(t *testing.T) {
		rc, err := dialRealityTestClient(t, ln.Addr().String(), sni, pub, sid, utls.HelloChrome_Auto)
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		pkt := []byte("PING_UDP_CMD2")
		var framed bytes.Buffer
		_ = binary.Write(&framed, binary.BigEndian, uint16(len(pkt)))
		framed.Write(pkt)
		if err := WriteRequest(rc, Request{
			UUID:    uidBytes,
			Command: CommandUDP,
			Host:    "127.0.0.1",
			Port:    upUDPPort,
		}, framed.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := ReadResponse(rc); err != nil {
			t.Fatal(err)
		}
		var rlen uint16
		if err := binary.Read(rc, binary.BigEndian, &rlen); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, rlen)
		if _, err := io.ReadFull(rc, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != "UDP:PING_UDP_CMD2" {
			t.Fatalf("udp echo got %q", got)
		}

		// 同时验证 vless.Client.OpenUDP 完整端到端收发
		cli, err := NewClient(ClientConfig{
			ServerIP:    "127.0.0.1",
			Port:        ln.Addr().(*net.TCPAddr).Port,
			UUID:        uidStr,
			PublicKey:   pub,
			ShortID:     sid,
			ServerName:  sni,
			Fingerprint: "chrome",
			Flow:        FlowVision,
		})
		if err != nil {
			t.Fatal(err)
		}
		uCtx, uCancel := context.WithTimeout(ctx, 5*time.Second)
		defer uCancel()
		us, err := cli.OpenUDP(uCtx, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(upUDPPort))))
		if err != nil {
			t.Fatalf("vless.Client.OpenUDP failed: %v", err)
		}
		defer us.Close()
		if err := us.Send([]byte("CLIENT_OPEN_UDP_OK")); err != nil {
			t.Fatalf("vless UDP Send failed: %v", err)
		}
		reply, err := us.Receive(uCtx)
		if err != nil || string(reply) != "UDP:CLIENT_OPEN_UDP_OK" {
			t.Fatalf("vless UDP Receive mismatch: got=%q err=%v", reply, err)
		}

		// 验证携带伪 TLS 1.3 记录字节的 UDP 载荷多次收发稳定无截断/错位
		tlsLike := append([]byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x17, 0x03, 0x03}, bytes.Repeat([]byte("Q"), 1200)...)
		for i := 0; i < 4; i++ {
			if err := us.Send(tlsLike); err != nil {
				t.Fatalf("vless UDP tlsLike send #%d failed: %v", i, err)
			}
			got2, err := us.Receive(uCtx)
			if err != nil || !bytes.Equal(got2, append([]byte("UDP:"), tlsLike...)) {
				t.Fatalf("vless UDP tlsLike recv #%d mismatch: got=%d err=%v", i, len(got2), err)
			}
		}
	})

	// 6. 测试 VLESS XUDP / Mux (cmd=3，含 8 字节 GlobalID + Full-Cone 同 sid 动态切换目标地址)
	t.Run("REALITY_XUDP_cmd3", func(t *testing.T) {
		upUDP2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer upUDP2.Close()
		go func() {
			buf := make([]byte, 4096)
			for {
				n, raddr, err := upUDP2.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = upUDP2.WriteToUDP(append([]byte("UDP2:"), buf[:n]...), raddr)
			}
		}()
		upUDP2Port := uint16(upUDP2.LocalAddr().(*net.UDPAddr).Port)

		rc, err := dialRealityTestClient(t, ln.Addr().String(), sni, pub, sid, utls.HelloIOS_Auto)
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		addrBytes, _ := appendPortThenAddress(nil, "127.0.0.1", upUDPPort)
		globalID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
		metaBody := make([]byte, 0, 2+1+1+1+len(addrBytes)+len(globalID))
		metaBody = binary.BigEndian.AppendUint16(metaBody, 1) // sid=1
		metaBody = append(metaBody, 1, 1, 2)                  // status=New, opt=Data, net=UDP
		metaBody = append(metaBody, addrBytes...)
		metaBody = append(metaBody, globalID[:]...)
		payload := []byte("PING_XUDP")
		var muxFrame bytes.Buffer
		_ = binary.Write(&muxFrame, binary.BigEndian, uint16(len(metaBody)))
		muxFrame.Write(metaBody)
		_ = binary.Write(&muxFrame, binary.BigEndian, uint16(len(payload)))
		muxFrame.Write(payload)

		if err := WriteRequest(rc, Request{
			UUID:    uidBytes,
			Command: CommandMux,
		}, muxFrame.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := ReadResponse(rc); err != nil {
			t.Fatal(err)
		}
		readMuxReply := func() string {
			t.Helper()
			var mlen uint16
			if err := binary.Read(rc, binary.BigEndian, &mlen); err != nil {
				t.Fatal(err)
			}
			meta := make([]byte, mlen)
			if _, err := io.ReadFull(rc, meta); err != nil {
				t.Fatal(err)
			}
			var plen uint16
			if err := binary.Read(rc, binary.BigEndian, &plen); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, plen)
			if _, err := io.ReadFull(rc, got); err != nil {
				t.Fatal(err)
			}
			return string(got)
		}
		if got := readMuxReply(); got != "UDP:PING_XUDP" {
			t.Fatalf("xudp echo #1 got %q", got)
		}

		// 在同一 sid=1 上发送 muxStatusKeep (2) 且携带第 2 个 UDP 目标地址（模拟 QUIC/STUN 多目标 Full-Cone XUDP）
		addr2Bytes, _ := appendPortThenAddress(nil, "127.0.0.1", upUDP2Port)
		keepMeta := make([]byte, 0, 2+1+1+1+len(addr2Bytes))
		keepMeta = binary.BigEndian.AppendUint16(keepMeta, 1) // sid=1
		keepMeta = append(keepMeta, 2, 1, 2)                  // status=Keep, opt=Data, net=UDP
		keepMeta = append(keepMeta, addr2Bytes...)
		payload2 := []byte("SECOND_TARGET")
		var keepFrame bytes.Buffer
		_ = binary.Write(&keepFrame, binary.BigEndian, uint16(len(keepMeta)))
		keepFrame.Write(keepMeta)
		_ = binary.Write(&keepFrame, binary.BigEndian, uint16(len(payload2)))
		keepFrame.Write(payload2)
		if _, err := rc.Write(keepFrame.Bytes()); err != nil {
			t.Fatal(err)
		}
		if got := readMuxReply(); got != "UDP2:SECOND_TARGET" {
			t.Fatalf("xudp Full-Cone second target got %q, want UDP2:SECOND_TARGET", got)
		}
	})

	// 7. 测试主动探测器（无 REALITY 密钥、相同 SNI）必须透明回落至伪装网站
	t.Run("UnauthorizedProbeFallsBackToRealDest", func(t *testing.T) {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("fallback TLS dial failed: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: " + sni + "\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 64)
		n, err := c.Read(got)
		if err != nil {
			t.Fatalf("read from fallback dest failed: %v", err)
		}
		if string(got[:n]) != "MOCK_REAL_DEST_OK" {
			t.Fatalf("fallback returned %q, want MOCK_REAL_DEST_OK", string(got[:n]))
		}
	})

	if srv.cfg.Uploaded.Load() == 0 || srv.cfg.Downloaded.Load() == 0 {
		t.Fatalf("expected non-zero shared traffic counters, got up=%d down=%d",
			srv.cfg.Uploaded.Load(), srv.cfg.Downloaded.Load())
	}
	_ = strconv.Itoa(int(upTCPPort))
}

type vlessClientRespConn struct {
	net.Conn
}

func TestVLESSClientEndToEndWithVisionDirectSpliceAndServerFirst(t *testing.T) {
	const sni = "itunes.apple.com"

	// 1. 本地模拟伪装目标站
	destTLS := selfSignedTLSConfig(t, sni)
	destLn, err := tls.Listen("tcp", "127.0.0.1:0", destTLS)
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
		reality.GlobalPostHandshakeRecordsLens.Store(destAddr+" "+sni+" "+alpn, []int{})
	}

	// 2. 启动内层 TLS 1.3 回显服务器
	innerTLS := selfSignedTLSConfig(t, "inner.vless.test")
	innerLn, err := tls.Listen("tcp", "127.0.0.1:0", innerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer innerLn.Close()
	go func() {
		for {
			c, err := innerLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 3. 启动服务端先发 banner 的明文服务器
	bannerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bannerLn.Close()
	go func() {
		for {
			c, err := bannerLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-VlessTest\r\n"))
			}(c)
		}
	}()

	// 4. 启动纯明文 TCP 回显服务器
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	go func() {
		for {
			c, err := plainLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 5. 启动 VLESS + REALITY + Vision 服务端
	uidStr := GenerateUUID()
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sid := GenerateShortID()
	srv, err := NewServer(ServerConfig{
		UUID:        uidStr,
		PrivateKey:  priv,
		ShortID:     sid,
		Dest:        destAddr,
		ServerNames: []string{sni},
		Dialer:      loopbackDialer{},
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
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.HandleConn(ctx, c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	cli, err := NewClient(ClientConfig{
		ServerIP:       host,
		Port:           port,
		UUID:           uidStr,
		PublicKey:      pub,
		ShortID:        sid,
		ServerName:     sni,
		Fingerprint:    "chrome",
		Flow:           FlowVision,
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 6a. 探活成功
	probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
	rtt, err := cli.Probe(probeCtx)
	probeCancel()
	if err != nil || rtt <= 0 {
		t.Fatalf("Probe failed: rtt=%v err=%v", rtt, err)
	}

	// 6b. 错误公钥应被判定为 RealityAuthError
	_, wrongPub, _ := GenerateRealityKeyPair()
	badCli, err := NewClient(ClientConfig{
		ServerIP:       host,
		Port:           port,
		UUID:           uidStr,
		PublicKey:      wrongPub,
		ShortID:        sid,
		ServerName:     sni,
		Fingerprint:    "chrome",
		Flow:           FlowVision,
		ConnectTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	badCtx, badCancel := context.WithTimeout(ctx, 3*time.Second)
	_, badErr := badCli.Probe(badCtx)
	badCancel()
	var authErr *RealityAuthError
	if !errors.As(badErr, &authErr) {
		t.Fatalf("expected RealityAuthError with wrong public key, got %v", badErr)
	}

	// 6c. 内层 TLS 1.3 256KiB + Vision 双向直通剥离
	tunConn, isVision, err := cli.OpenTCP(ctx, innerLn.Addr().String())
	if err != nil || !isVision {
		t.Fatalf("OpenTCP failed: isVision=%v err=%v", isVision, err)
	}
	defer tunConn.Close()

	payload := make([]byte, 256<<10)
	_, _ = rand.Read(payload)
	innerCli := tls.Client(tunConn, &tls.Config{ServerName: "inner.vless.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := innerCli.HandshakeContext(ctx); err != nil {
		t.Fatalf("inner TLS 1.3 handshake via vless.Client failed: %v", err)
	}
	go func() {
		_, _ = innerCli.Write(payload)
		if cw, ok := tunConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(innerCli, echo); err != nil {
		t.Fatalf("inner TLS 1.3 read failed: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("256KiB inner TLS 1.3 payload mismatch")
	}
	vc := tunConn.(*VisionConn)
	if !vc.IsReadDirect() || !vc.IsWriteDirect() {
		t.Fatalf("expected bidirectional Vision direct splice: read=%v write=%v", vc.IsReadDirect(), vc.IsWriteDirect())
	}

	// 6d. 服务端先发数据（SSH banner）依靠 15ms 自动冲刷正常收发
	bConn, _, err := cli.OpenTCP(ctx, bannerLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer bConn.Close()
	banner, err := io.ReadAll(bConn)
	if err != nil || string(banner) != "SSH-2.0-VlessTest\r\n" {
		t.Fatalf("server-first banner failed: %q err=%v", string(banner), err)
	}

	// 6e. 无 Vision 流控纯 VLESS TCP 回显
	plainCli, err := NewClient(ClientConfig{
		ServerIP:       host,
		Port:           port,
		UUID:           uidStr,
		PublicKey:      pub,
		ShortID:        sid,
		ServerName:     sni,
		Fingerprint:    "ios",
		Flow:           "",
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	pConn, hasVision, err := plainCli.OpenTCP(ctx, plainLn.Addr().String())
	if err != nil || hasVision {
		t.Fatalf("plain OpenTCP failed: hasVision=%v err=%v", hasVision, err)
	}
	defer pConn.Close()
	if _, err := pConn.Write([]byte("hello-vless-plain")); err != nil {
		t.Fatal(err)
	}
	pbuf := make([]byte, 17)
	if _, err := io.ReadFull(pConn, pbuf); err != nil || string(pbuf) != "hello-vless-plain" {
		t.Fatalf("plain VLESS echo failed: %q err=%v", string(pbuf), err)
	}

	// 6f. 错误 UUID 的 Probe 必须拒绝而不是返回假延迟
	badUUIDCli, err := NewClient(ClientConfig{
		ServerIP:       host,
		Port:           port,
		UUID:           GenerateUUID(),
		PublicKey:      pub,
		ShortID:        sid,
		ServerName:     sni,
		Fingerprint:    "android",
		Flow:           FlowVision,
		ConnectTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	badUctx, badUcancel := context.WithTimeout(ctx, 3*time.Second)
	if _, berr := badUUIDCli.Probe(badUctx); berr == nil {
		badUcancel()
		t.Fatal("expected Probe with wrong UUID to fail")
	}
	badUcancel()
}

func TestVisionPlaintextAfterEndDoesNotDeadlockOnUUIDByte(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	uid := [16]byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	vc := &VisionConn{
		conn:                   a,
		rawConn:                a,
		userUUID:               uid,
		numberOfPacketToFilter: 8,
		remainingServerHello:   -1,
		withinPaddingBuffers:   true,
		remainingCommand:       -1,
		remainingContent:       -1,
		remainingPadding:       -1,
		readScratch:            make([]byte, visionMaxBlock),
		isPadding:              true,
	}

	go func() {
		// 第一块：携带 16B UUID + 5B Vision 头（visionCmdEnd, len=5, pad=0）+ 5B 明文
		pkt1 := append([]byte{}, uid[:]...)
		pkt1 = append(pkt1, visionCmdEnd, 0, 5, 0, 0)
		pkt1 = append(pkt1, []byte("hello")...)
		_, _ = b.Write(pkt1)
		// 第二块：退出填充后发送首字节恰好等于 uid[0] (0xAA) 的 4 字节明文；若未修复会吞入 initPrefixBuf 永久阻塞
		_, _ = b.Write([]byte{0xAA, 0x01, 0x02, 0x03})
	}()

	buf := make([]byte, 32)
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	n1, err := vc.Read(buf)
	if err != nil || string(buf[:n1]) != "hello" {
		t.Fatalf("first read mismatch: %q err=%v", buf[:n1], err)
	}
	n2, err := vc.Read(buf)
	if err != nil || !bytes.Equal(buf[:n2], []byte{0xAA, 0x01, 0x02, 0x03}) {
		t.Fatalf("second read after visionCmdEnd stalled or corrupted: %x err=%v", buf[:n2], err)
	}
}
