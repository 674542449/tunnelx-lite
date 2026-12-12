package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

func chainFreeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func startChainTestSOCKS5(t *testing.T, wantUser, wantPass, mapDomain, realAddr string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var connects atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02})
				var ah [2]byte
				if _, err := io.ReadFull(conn, ah[:]); err != nil {
					return
				}
				u := make([]byte, ah[1])
				if _, err := io.ReadFull(conn, u); err != nil {
					return
				}
				var pl [1]byte
				if _, err := io.ReadFull(conn, pl[:]); err != nil {
					return
				}
				p := make([]byte, pl[0])
				if _, err := io.ReadFull(conn, p); err != nil {
					return
				}
				if string(u) != wantUser || string(p) != wantPass {
					_, _ = conn.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = conn.Write([]byte{0x01, 0x00})

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var dl [1]byte
					if _, err := io.ReadFull(conn, dl[:]); err != nil {
						return
					}
					d := make([]byte, dl[0])
					if _, err := io.ReadFull(conn, d); err != nil {
						return
					}
					host = string(d)
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(portBuf[:]))
				dialAddr := net.JoinHostPort(host, strconv.Itoa(port))
				if mapDomain != "" && host == mapDomain {
					dialAddr = realAddr
				}
				up, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				connects.Add(1)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &connects
}

func TestChainedProxyFrontTXWarpToLandingSOCKS5(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-via-txwarp-and-socks5")
	}))
	defer site.Close()

	s5Addr, s5Connects := startChainTestSOCKS5(t, "chainUser", "chainPass", "chain-landing.txlite.org", site.Listener.Addr().String())
	s5Host, s5PortStr, _ := net.SplitHostPort(s5Addr)
	s5Port, _ := strconv.Atoi(s5PortStr)

	priv, pub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	token := base64.RawURLEncoding.EncodeToString(tokRaw)
	warpListen := chainFreeAddr(t)
	srv, err := server.New(config.Server{
		WarpListen:            warpListen,
		WarpPrivateKey:        priv,
		Tokens:                []string{token},
		AllowedPrivateTargets: []string{s5Addr},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() { _ = srv.Serve(srvCtx) }()
	for i := 0; i < 50; i++ {
		if srv.WarpAddr() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_, warpPortStr, _ := net.SplitHostPort(warpListen)
	warpPort, _ := strconv.Atoi(warpPortStr)

	frontLink := share.Link{
		Protocol:      share.WarpScheme,
		Name:          "前置TXWarp",
		Host:          "127.0.0.1",
		Port:          warpPort,
		Token:         token,
		WarpPublicKey: pub,
	}
	landingLink := share.Link{
		Protocol: share.SOCKS5Scheme,
		Name:     "落地SOCKS5",
		Host:     s5Host,
		Port:     s5Port,
		Username: "chainUser",
		Token:    "chainPass",
	}
	hy2Link := share.Link{
		Protocol: share.Hy2Scheme,
		Name:     "UDP节点",
		Host:     "127.0.0.1",
		Port:     19999,
		Token:    "pass1234",
		Insecure: true,
	}

	eng, err := New(t.TempDir(), Settings{
		SOCKS: chainFreeAddr(t),
		HTTP:  chainFreeAddr(t),
		Web:   chainFreeAddr(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	added, _, err := eng.Import(frontLink.String() + "\n" + landingLink.String() + "\n" + hy2Link.String())
	if err != nil || added != 3 {
		t.Fatalf("Import failed: added=%d err=%v", added, err)
	}
	list := eng.Servers()
	var warpID, s5ID, hy2ID string
	for _, item := range list {
		switch item.Protocol {
		case "txwarp":
			warpID = item.ID
		case "socks5":
			s5ID = item.ID
		case "hysteria2":
			hy2ID = item.ID
		}
	}

	// 禁止将 Hysteria 2 设为链式落地
	if err := eng.SetDialerProxy(hy2ID, warpID); err == nil {
		t.Fatal("expected error when setting dialer proxy on hysteria2 landing")
	}
	// 禁止自环
	if err := eng.SetDialerProxy(s5ID, s5ID); err == nil {
		t.Fatal("expected self-loop error")
	}
	// 设置前置：前置TXWarp -> 落地SOCKS5
	if err := eng.SetDialerProxy(s5ID, warpID); err != nil {
		t.Fatalf("SetDialerProxy failed: %v", err)
	}
	// 禁止形成环路
	if err := eng.SetDialerProxy(warpID, s5ID); err == nil {
		t.Fatal("expected cycle error")
	}

	var foundLanding ServerView
	for _, item := range eng.Servers() {
		if item.ID == s5ID {
			foundLanding = item
		}
	}
	if foundLanding.DialerProxyID != warpID || foundLanding.DialerProxyName != "前置TXWarp" {
		t.Fatalf("unexpected DialerProxy metadata: %+v", foundLanding)
	}

	// 验证链式测速
	ms, err := eng.Probe(s5ID)
	if err != nil || ms < 1 {
		t.Fatalf("chained Probe failed: ms=%d err=%v", ms, err)
	}

	// 全局模式下连接（不修改宿主机系统代理）
	if err := eng.SaveProxyMode(routing.Global, ""); err != nil {
		t.Fatal(err)
	}
	if err := eng.Connect(s5ID, false); err != nil {
		t.Fatalf("chained Connect failed: %v", err)
	}

	st := eng.Status()
	chains, _ := st["chain_names"].([]string)
	if len(chains) != 2 || chains[0] != "前置TXWarp" || chains[1] != "落地SOCKS5" {
		t.Fatalf("unexpected chain_names in Status: %+v", st["chain_names"])
	}

	// 经本地 HTTP 代理请求非本地域名，强制走完整链式通道：客户端 -> 前置TXWarp -> 落地SOCKS5 -> target
	proxyURL, _ := url.Parse("http://" + eng.Settings().HTTP)
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := hc.Get("http://chain-landing.txlite.org/ok")
	if err != nil {
		t.Fatalf("GET via chained proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok-via-txwarp-and-socks5" {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if s5Connects.Load() < 1 {
		t.Fatalf("expected SOCKS5 landing to handle request, connects=%d", s5Connects.Load())
	}

	// 活跃链式前置不允许删除
	if err := eng.Remove(warpID); err == nil {
		t.Fatal("expected error deleting active dialer proxy while connected")
	}
	// 活跃链式前置不允许改绑
	if err := eng.SetDialerProxy(s5ID, ""); err == nil {
		t.Fatal("expected error clearing dialer proxy while connected")
	}

	if err := eng.Disconnect(); err != nil {
		t.Fatal(err)
	}
	// 断开后删除前置节点应自动清理落地节点的 DialerProxyID
	if err := eng.Remove(warpID); err != nil {
		t.Fatalf("Remove front after disconnect failed: %v", err)
	}
	remaining := eng.Servers()
	for _, item := range remaining {
		if item.ID == s5ID && (item.DialerProxyID != "" || item.DialerProxyName != "") {
			t.Fatalf("expected DialerProxy cleared after removing front: %+v", item)
		}
	}
	if strings.Contains(remaining[0].Name, "wrong") {
		t.Fatal("unexpected")
	}
}
