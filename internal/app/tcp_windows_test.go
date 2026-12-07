package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/server"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

func tcpTestServer(t *testing.T, allowed string) share.Link {
	t.Helper()
	priv, pub, _ := warp.GenerateKeyPair()
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	token := base64.RawURLEncoding.EncodeToString(tok)
	listen := freeAddr(t)
	s, err := server.New(config.Server{
		WarpListen:            listen,
		WarpPrivateKey:        priv,
		Tokens:                []string{token},
		AllowedPrivateTargets: []string{allowed},
		DNSCacheTTL:           60,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx)
	for i := 0; i < 50; i++ {
		if s.WarpAddr() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_, port, _ := net.SplitHostPort(listen)
	p, _ := strconv.Atoi(port)
	return share.Link{Protocol: share.WarpScheme, Name: "t", Host: "127.0.0.1", Port: p, Token: token, WarpPublicKey: pub}
}

func TestTCPTransportPreferencesAndLegacyMigration(t *testing.T) {
	site := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello over fast tcp") })}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go site.Serve(ln)
	defer site.Close()
	link := tcpTestServer(t, ln.Addr().String())

	e, err := New(t.TempDir(), Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"h2", "quic", "auto", "bogus"} {
		if err = e.SaveTransport(bad); err == nil {
			t.Fatalf("invalid transport %q accepted", bad)
		}
	}
	_, _, _ = e.Import(link.String())
	_ = e.SaveProxyMode(routing.Global, "")
	if err = e.SaveTransport("tcp"); err != nil {
		t.Fatal(err)
	}
	if err = e.Connect(e.Servers()[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err = e.SaveTransport("tcp"); err == nil {
		t.Fatal("transport changed while connected")
	}
	if got := e.Status()["transport"]; got != "txwarp" {
		t.Fatalf("expected active transport txwarp, got %v", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	tun, err := e.mux.OpenTCPFast(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(tun, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(tun), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	tun.Close()
	cancel()
	if string(b) != "hello over fast tcp" || tun.Transport() != "txwarp" {
		t.Fatalf("response or transport mismatch: %q %q", string(b), tun.Transport())
	}
	e.Close()

	for _, legacy := range []string{`{"proxy_mode":"bypass_cn","transport":"quic","down_mbps":300}`, `{"proxy_mode":"bypass_cn","transport":"h2"}`} {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		_ = os.MkdirAll(stateDir, 0700)
		_ = os.WriteFile(filepath.Join(stateDir, "preferences.json"), []byte(legacy), 0600)
		e, err := New(root, Settings{SOCKS: freeAddr(t), HTTP: freeAddr(t), Web: freeAddr(t)})
		if err != nil || e.Status()["startup_warning"] != "" {
			t.Fatalf("legacy transport failed to migrate cleanly: err=%v warning=%q", err, e.Status()["startup_warning"])
		}
		e.Close()
	}
}
