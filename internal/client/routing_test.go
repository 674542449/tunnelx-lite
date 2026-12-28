package client

import (
	"bufio"
	"bytes"
	"context"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestBypassHTTPAndSOCKSReachOriginWithoutTunnel(t *testing.T) {
	var tunneled atomic.Int32
	cfg := poolServer(t, func(w http.ResponseWriter, r *http.Request) { tunneled.Add(1); w.WriteHeader(502) })
	m, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	m.Config.SOCKSListen = "127.0.0.1:0"
	m.Config.HTTPListen = "127.0.0.1:0"
	p := NewProxy(m)
	defer p.Close()
	rules, e := routing.Builtin()
	if e != nil {
		t.Fatal(e)
	}
	p.Router, e = routing.New(rules, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Start(); e != nil {
		t.Fatal(e)
	}
	payload := bytes.Repeat([]byte("direct-download-"), 65536)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer origin.Close()
	front := httptest.NewServer(p)
	defer front.Close()
	u, _ := url.Parse(front.URL)
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	defer tr.CloseIdleConnections()
	h := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, e := h.Get(origin.URL)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || !bytes.Equal(b, payload) {
		t.Fatal("direct HTTP corrupted", e)
	}
	c, e := net.DialTimeout("tcp", p.socks.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	greeting := make([]byte, 2)
	if _, e = io.ReadFull(c, greeting); e != nil || greeting[1] != 0 {
		t.Fatal(e)
	}
	target, _ := url.Parse(origin.URL)
	address, _ := encodeAddress(target.Host)
	c.Write(append([]byte{5, 1, 0}, address...))
	reply := make([]byte, 3)
	if _, e = io.ReadFull(c, reply); e != nil || reply[1] != 0 {
		t.Fatal(reply, e)
	}
	if _, _, e = readAddress(c); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"))
	response, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	b, e = io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || !bytes.Equal(b, payload) {
		t.Fatal("direct SOCKS corrupted", e)
	}
	if tunneled.Load() != 0 {
		t.Fatal("direct flow reached remote tunnel")
	}
	// Global mode must send public targets to the tunnel handler. (Local
	// addresses such as this loopback origin go direct; see local_route_test.go.)
	global := NewProxy(m)
	defer global.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stream, _ := global.openTCP(ctx, "203.0.113.10:80")
	if stream != nil {
		stream.Read(make([]byte, 1)) // fast open: wait for the server's answer
		stream.Close()
	}
	if tunneled.Load() == 0 {
		t.Fatal("global mode bypassed tunnel")
	}
}
func TestBypassUDPAndSOCKS5Associate(t *testing.T) {
	cfg := poolServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("direct UDP reached upstream TCP handler")
		w.WriteHeader(502)
	})
	m, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	m.Config.SOCKSListen = "127.0.0.1:0"
	m.Config.HTTPListen = "127.0.0.1:0"
	p := NewProxy(m)
	rules, _ := routing.Builtin()
	p.Router, _ = routing.New(rules, "")
	if e = p.Start(); e != nil {
		t.Fatal(e)
	}
	defer p.Close()

	origin, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer origin.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := origin.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = origin.WriteTo(b[:n], a)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. 绕过大陆 / 本地直连目标：UDP 直接可达
	stream, err := p.openUDP(ctx, origin.LocalAddr().String())
	if err != nil {
		t.Fatalf("expected direct UDP to succeed, got %v", err)
	}
	if err := stream.Send([]byte("direct-udp-payload")); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	got, err := stream.Receive(ctx)
	stream.Close()
	if err != nil || string(got) != "direct-udp-payload" {
		t.Fatalf("direct UDP mismatch: got=%q err=%v", got, err)
	}

	// 2. 非 TUN 模式下 SOCKS5 UDP ASSOCIATE (cmd=3) 成功返回 0x00 并中继回环 UDP
	sc, err := net.DialTimeout("tcp", p.socks.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	sc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = sc.Write([]byte{5, 1, 0})
	authReply := make([]byte, 2)
	if _, err = io.ReadFull(sc, authReply); err != nil || authReply[1] != 0 {
		t.Fatal(authReply, err)
	}
	_, _ = sc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var hdr [3]byte
	if _, err = io.ReadFull(sc, hdr[:]); err != nil || hdr[1] != 0 {
		t.Fatalf("expected SOCKS5 UDP ASSOCIATE reply=0, got %v err=%v", hdr, err)
	}
	relayAddr, _, err := readAddress(sc)
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.Dial("udp4", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(3 * time.Second))
	encTarget, _ := encodeAddress(origin.LocalAddr().String())
	pkt := append([]byte{0, 0, 0}, encTarget...)
	pkt = append(pkt, []byte("socks5-txwarp-udp")...)
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2048)
	n, err := uc.Read(resp)
	if err != nil || n <= 3+len(encTarget) || !bytes.Equal(resp[3+len(encTarget):n], []byte("socks5-txwarp-udp")) {
		t.Fatalf("SOCKS5 UDP echo mismatch: n=%d err=%v", n, err)
	}

	// 3. TUN 模式下 :53 DNS 拦截仍正常工作
	p.TUN = true
	dnsStream, err := p.openUDP(ctx, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("expected TUN local :53 DNS interceptor to remain available, got %v", err)
	}
	dnsStream.Close()

	// 4. 仅 HTTP CONNECT 出站代理不支持代理 UDP，但绕过大陆直连 UDP 仍正常放行
	httpCfg := cfg
	httpCfg.Protocol = "http"
	httpCfg.Transport = "http"
	httpCfg.TargetHost = "127.0.0.1"
	httpMux, err := New(httpCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer httpMux.Close()
	if httpMux.SupportsUDP() {
		t.Fatal("expected HTTP CONNECT proxy to report SupportsUDP=false")
	}
	if _, err := httpMux.OpenUDP(ctx, "8.8.8.8:443"); err != errUDPDisabled {
		t.Fatalf("expected HTTP Mux.OpenUDP to return errUDPDisabled, got %v", err)
	}
	hp := NewProxy(httpMux)
	hp.Router = p.Router
	defer hp.Close()
	ds, err := hp.openUDP(ctx, origin.LocalAddr().String())
	if err != nil {
		t.Fatalf("expected direct UDP on Bypass CN to work even on HTTP proxy, got %v", err)
	}
	ds.Close()
	if _, err := hp.openUDP(ctx, "1.1.1.1:443"); err != errUDPDisabled {
		t.Fatalf("expected proxied UDP on HTTP proxy to return errUDPDisabled, got %v", err)
	}
}
