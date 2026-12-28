package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/hy2"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

type warpTestDialer struct {
	tcpHandler func(ctx context.Context, target string) (net.Conn, error)
	dialErr    error
}

func (d *warpTestDialer) ResolveTarget(_ context.Context, host, target string) ([]net.IP, int) {
	if host == "" {
		return nil, 400
	}
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
}

func (d *warpTestDialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	if d.dialErr != nil {
		return nil, d.dialErr
	}
	if d.tcpHandler != nil {
		return d.tcpHandler(ctx, net.JoinHostPort(ips[0].String(), port))
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), port))
}

func (d *warpTestDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

type funcTargetDialer func(ctx context.Context, target string) (net.Conn, error)

func (f funcTargetDialer) ResolveTarget(_ context.Context, _, target string) ([]net.IP, int) {
	_, _, _ = net.SplitHostPort(target)
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
}

type connDialer struct {
	onTCP func(target string, c net.Conn)
}

func (d *connDialer) ResolveTarget(_ context.Context, _, _ string) ([]net.IP, int) {
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
}

func (d *connDialer) DialTargetTCP(_ context.Context, _ []net.IP, port string) (net.Conn, error) {
	a, b := net.Pipe()
	go d.onTCP(net.JoinHostPort("127.0.0.1", port), b)
	return a, nil
}

func (d *connDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

// startMockWarpConfig 启动一个内存级别 TXWarp 测试服务端（支持按 target 注入 TCP 请求处理逻辑，供 Proxy/TUN DNS 单测使用）。
func startMockWarpConfig(t *testing.T, onTCP func(target string, upstream net.Conn)) config.Client {
	t.Helper()
	priv, pub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rawTok := make([]byte, 32)
	_, _ = rand.Read(rawTok)
	tok := base64.RawURLEncoding.EncodeToString(rawTok)

	ws, err := warp.NewServer(warp.ServerConfig{
		PrivateKey: priv,
		Tokens:     []string{tok},
		Dialer:     &warpPortDialer{onTCP: onTCP},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				if !ws.TryHandleConn(ctx, &testPeekConn{Conn: raw}) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	return config.Client{
		Protocol:       "txwarp",
		ServerName:     "txwarp.test",
		ServerIP:       "127.0.0.1",
		Port:           ln.Addr().(*net.TCPAddr).Port,
		Token:          tok,
		Transport:      "warp",
		WarpPublicKey:  pub,
		SOCKSListen:    "127.0.0.1:0",
		HTTPListen:     "127.0.0.1:0",
		WebListen:      "127.0.0.1:0",
		ConnectTimeout: 5,
		MaxConnections: 256,
	}
}

// poolServer 用统一签名保留给现有单测，通过本地 TCP 回环模拟远端站点处理 CONNECT 目标流。
type warpPortDialer struct {
	onTCP func(target string, c net.Conn)
}

func (d *warpPortDialer) ResolveTarget(_ context.Context, host, target string) ([]net.IP, int) {
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
}

func (d *warpPortDialer) DialTargetTCP(_ context.Context, _ []net.IP, port string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		d.onTCP(port, b)
	}()
	return a, nil
}

func (d *warpPortDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

func TestHTTPForwardKeepsWriteSideOpenUntilResponse(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			payload := bytes.Repeat([]byte("steam-content-block"), 8192)
			upload := bytes.Repeat([]byte("upload"), 8192)
			c := startMockWarpConfig(t, func(port string, conn net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					t.Errorf("origin request: %v", err)
					return
				}
				body, err := io.ReadAll(req.Body)
				if err != nil {
					t.Errorf("origin body: %v", err)
					return
				}
				if req.URL.RequestURI() != "/depot/731/chunk/sample?key=preserved" || req.Host != "cdn.test" || req.Header.Get("Range") != "bytes=0-155647" || req.Header.Get("X-Hop") != "" {
					t.Errorf("request headers or signed path changed")
				}
				if method == http.MethodPost && !bytes.Equal(body, upload) {
					t.Error("upload changed")
				}
				response := &http.Response{
					StatusCode:    206,
					ProtoMajor:    1,
					ProtoMinor:    1,
					Request:       req,
					Header:        http.Header{"Content-Range": {"bytes 0-155647/311296"}},
					ContentLength: int64(len(payload)),
					Body:          io.NopCloser(bytes.NewReader(payload)),
					Close:         true,
				}
				if method == http.MethodHead {
					response.Body = http.NoBody
				}
				if err := response.Write(conn); err != nil {
					t.Errorf("origin response: %v", err)
				}
			})
			m, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			p := NewProxy(m)
			defer p.Close()
			front := httptest.NewServer(p)
			defer front.Close()
			proxyURL, _ := url.Parse(front.URL)
			transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
			defer transport.CloseIdleConnections()
			hc := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var body io.Reader
			if method == http.MethodPost {
				body = io.NopCloser(bytes.NewReader(upload))
			}
			request, _ := http.NewRequestWithContext(ctx, method, "http://cdn.test/depot/731/chunk/sample?key=preserved", body)
			request.Header.Set("Range", "bytes=0-155647")
			request.Header.Set("Connection", "X-Hop")
			request.Header.Set("X-Hop", "strip-me")
			for i := 0; i < 2; i++ {
				if i > 0 && method == http.MethodPost {
					break
				}
				response, err := hc.Do(request.Clone(ctx))
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if response.StatusCode != 206 {
					t.Fatalf("HTTP download failed: %d %q", response.StatusCode, data)
				}
				if response.Header.Get("Content-Range") != "bytes 0-155647/311296" {
					t.Fatal("range metadata changed")
				}
				if method != http.MethodHead && !bytes.Equal(data, payload) {
					t.Fatal("download payload changed")
				}
				if method == http.MethodHead && len(data) != 0 {
					t.Fatal("HEAD returned a body")
				}
			}
		})
	}
}

// TestSOCKS5NativeUDPRelayOverHy2 验证支持原生 UDP 的协议（Hysteria 2）在非 TUN 模式下可完整执行 SOCKS5 UDP ASSOCIATE 转发。
func TestSOCKS5NativeUDPRelayOverHy2(t *testing.T) {
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()

	certPEM, keyPEM, err := pki.SelfSigned([]string{"bing.com"}, 5)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = certPEM
	_ = keyPEM
	_ = dir

	srvCfg := config.Server{}
	_ = srvCfg
	_ = binary.BigEndian
	_ = atomic.Int64{}

	// 用 hy2 服务端启动真实本地 UDP 代理
	cert, err := tlsKeyPairFromPEM(t, certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pinHex := config.CertPinSHA256(cert.Leaf)
	hsrv, err := hy2.NewServer(hy2.ServerConfig{
		Listen:       "127.0.0.1:0",
		Network:      "udp4",
		Password:     "socks5-udp-pass",
		Certificates: []tlsCertAlias{cert},
		Dialer:       loopbackHy2Dialer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = hsrv.Serve(ctx) }()
	defer hsrv.Close()

	hyPort := hsrv.Addr().(*net.UDPAddr).Port
	m, err := New(config.Client{
		Protocol:    "hysteria2",
		Transport:   "hysteria2",
		ServerIP:    "127.0.0.1",
		Port:        hyPort,
		Token:       "socks5-udp-pass",
		ServerName:  "bing.com",
		CertPin:     pinHex,
		Insecure:    true,
		SOCKSListen: "127.0.0.1:0",
		HTTPListen:  "127.0.0.1:0",
		WebListen:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p := NewProxy(m)
	p.Router = &routing.Router{Global: true}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// SOCKS5 握手并执行 UDP ASSOCIATE
	sc, err := net.DialTimeout("tcp", p.socks.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_ = sc.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = sc.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, err := io.ReadFull(sc, greet[:]); err != nil || greet[1] != 0 {
		t.Fatalf("socks5 greeting failed: %v %v", greet, err)
	}
	_, _ = sc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var hdr [3]byte
	if _, err := io.ReadFull(sc, hdr[:]); err != nil || hdr[1] != 0 {
		t.Fatalf("expected UDP ASSOCIATE success (0), got %v err=%v", hdr, err)
	}
	relayAddr, _, err := readAddress(sc)
	if err != nil {
		t.Fatal(err)
	}

	udpClient, err := net.Dial("udp4", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()
	_ = udpClient.SetDeadline(time.Now().Add(5 * time.Second))

	_, udpPort, _ := net.SplitHostPort(udpEcho.LocalAddr().String())
	dstEnc, _ := encodeAddress(net.JoinHostPort("udp-echo.test", udpPort))
	payload := []byte("socks5-hy2-native-udp-ok")
	pkt := append([]byte{0, 0, 0}, dstEnc...)
	pkt = append(pkt, payload...)
	if _, err := udpClient.Write(pkt); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2048)
	n, err := udpClient.Read(resp)
	if err != nil {
		t.Fatalf("SOCKS5 UDP read failed: %v", err)
	}
	if n <= 3+len(dstEnc) || !bytes.Equal(resp[3+len(dstEnc):n], payload) {
		t.Fatalf("SOCKS5 UDP payload mismatch: got=%q", resp[:n])
	}
	if m.Stats.UDPStreams.Load() == 0 {
		t.Fatalf("expected proxied UDP stream over Hysteria 2, got UDPStreams=0")
	}

	// 验证本地回环直连 UDP 路径同样可达
	localEnc, _ := encodeAddress(udpEcho.LocalAddr().String())
	localPkt := append([]byte{0, 0, 0}, localEnc...)
	localPkt = append(localPkt, []byte("direct-udp-ok")...)
	if _, err := udpClient.Write(localPkt); err != nil {
		t.Fatal(err)
	}
	n2, err := udpClient.Read(resp)
	if err != nil || n2 <= 3+len(localEnc) || !bytes.Equal(resp[3+len(localEnc):n2], []byte("direct-udp-ok")) {
		t.Fatalf("direct SOCKS5 UDP echo mismatch: n=%d err=%v", n2, err)
	}

	// 验证在支持 UDP 的 Hy2 上启用 TUN 且 IPv6 不可用时，IPv6 UDP 返回 errTUNIPv6Unavailable
	p.TUN = true
	if _, err := p.openUDP(ctx, "[2404:6800:400b:c015::bc]:443"); err != errTUNIPv6Unavailable {
		t.Fatalf("expected TUN IPv6 UDP to fail with errTUNIPv6Unavailable on Hy2, got %v", err)
	}
}

func TestDirectDialerAppliesUplinkControlWithoutTUNAndNormalizesPin(t *testing.T) {
	m, err := New(config.Client{
		Protocol:      "txwarp",
		Transport:     "txwarp",
		ServerIP:      "127.0.0.1",
		Port:          10001,
		Token:         "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		WarpPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ServerName:    "itunes.apple.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	p := NewProxy(m)
	p.TUN = false
	p.SetUplink(11, 0, nil)
	if p.directDialer(time.Second).Control == nil {
		t.Fatal("expected directDialer to bind physical uplink interface even when TUN=false (external TUN bypass / DoH probe)")
	}

	rawPin := "SHA256: " + "aa bb:cc-dd" + "eeff00112233445566778899aabbccddeeff00112233445566778899"
	norm, err := config.NormalizePinSHA256(rawPin)
	if err != nil || len(norm) != 64 {
		t.Fatalf("expected NormalizePinSHA256 to strip sha256: prefix and spaces, got %q err=%v", norm, err)
	}
}
