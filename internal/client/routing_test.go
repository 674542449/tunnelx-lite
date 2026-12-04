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
func TestUDPDisabledUnderAllModes(t *testing.T) {
	cfg := poolServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("disabled UDP reached upstream server")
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

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. 绕过大陆直连目标：UDP 必须被拒绝
	if _, err := p.openUDP(ctx, "223.5.5.5:443"); err != errUDPDisabled {
		t.Fatalf("expected bypass non-DNS UDP to fail with errUDPDisabled, got %v", err)
	}
	// 2. 海外代理目标：UDP 必须被拒绝
	if _, err := p.openUDP(ctx, "1.1.1.1:443"); err != errUDPDisabled {
		t.Fatalf("expected proxy non-DNS UDP to fail with errUDPDisabled, got %v", err)
	}
	// 3. Mux.OpenUDP：直接调用也必须被拒绝
	if _, err := m.OpenUDP(ctx, "8.8.8.8:443"); err != errUDPDisabled {
		t.Fatalf("expected Mux.OpenUDP to fail with errUDPDisabled, got %v", err)
	}
	// 4. 非 TUN 模式下 SOCKS5 UDP ASSOCIATE (cmd=3) 必须直接返回 0x07 (Command not supported)
	sc, err := net.DialTimeout("tcp", p.socks.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	sc.SetDeadline(time.Now().Add(2 * time.Second))
	sc.Write([]byte{5, 1, 0})
	authReply := make([]byte, 2)
	if _, err = io.ReadFull(sc, authReply); err != nil {
		t.Fatal(err)
	}
	sc.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	assocReply := make([]byte, 10)
	if _, err = io.ReadFull(sc, assocReply); err != nil {
		t.Fatal(err)
	}
	if assocReply[1] != 7 {
		t.Fatalf("expected SOCKS5 UDP ASSOCIATE reply=7 (Command not supported), got %d", assocReply[1])
	}
	// 5. TUN 模式下非 53 端口同样拒绝，仅虚拟网卡本地 :53 DNS 拦截保留（上游走 TCP/DoH）
	p.TUN = true
	if _, err := p.openUDP(ctx, "1.1.1.1:443"); err != errUDPDisabled {
		t.Fatalf("expected TUN QUIC UDP:443 to fail with errUDPDisabled, got %v", err)
	}
	dnsStream, err := p.openUDP(ctx, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("expected TUN local :53 DNS interceptor to remain available, got %v", err)
	}
	dnsStream.Close()
}
