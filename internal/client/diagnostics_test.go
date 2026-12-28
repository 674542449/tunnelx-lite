package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

type tlsCertAlias = tls.Certificate

func tlsKeyPairFromPEM(t *testing.T, certPEM, keyPEM []byte) (tls.Certificate, error) {
	t.Helper()
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if block, _ := pem.Decode(certPEM); block != nil {
		c.Leaf, _ = x509.ParseCertificate(block.Bytes)
	}
	return c, nil
}

type loopbackHy2Dialer struct{}

func (loopbackHy2Dialer) ResolveTarget(_ context.Context, host, _ string) ([]net.IP, int) {
	if host == "udp-echo.test" {
		return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, 0
	}
	return nil, 502
}

func (loopbackHy2Dialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), port))
}

// testPeekConn 实现 warp.PeekConn 接口，供单测中的 warp.Server.TryHandleConn 使用。
type testPeekConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *testPeekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		if n == len(c.buf) {
			c.buf = nil
		} else {
			c.buf = c.buf[n:]
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *testPeekConn) Peek(n int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) < n {
		tmp := make([]byte, n-len(c.buf))
		m, err := c.Conn.Read(tmp)
		if m > 0 {
			c.buf = append(c.buf, tmp[:m]...)
		}
		if err != nil {
			out := make([]byte, len(c.buf))
			copy(out, c.buf)
			return out, err
		}
	}
	out := make([]byte, n)
	copy(out, c.buf[:n])
	return out, nil
}

// poolServer 保留供既有 client 测试调用，内部通过 TXWarp 服务端处理入站 target HTTP CONNECT 请求。
func poolServer(t *testing.T, handler http.HandlerFunc) config.Client {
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
		Dialer:     &httpHandlerDialer{handler: handler},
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
		ConnectTimeout: 2,
		MaxConnections: 256,
	}
}

type httpHandlerDialer struct {
	handler http.HandlerFunc
}

func (d *httpHandlerDialer) ResolveTarget(_ context.Context, host, target string) ([]net.IP, int) {
	if target == "deny.internal:443" {
		return nil, 403
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, 0
	}
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0
}

func (d *httpHandlerDialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	a, b := net.Pipe()
	req := &http.Request{
		Method: "CONNECT",
		Host:   net.JoinHostPort(ips[0].String(), port),
		Header: make(http.Header),
		Body:   b,
	}
	req = req.WithContext(ctx)
	w := &pipeResponseWriter{conn: b, hdr: make(http.Header), ready: make(chan struct{})}
	go func() {
		defer b.Close()
		d.handler(w, req)
	}()
	// 若 handler 阻塞等待 ctx 且未 WriteHeader，允许 OpenTCP 继续直到 WriteHeader/Close
	select {
	case <-w.ready:
		if w.status >= 400 {
			_ = a.Close()
			_ = b.Close()
			return nil, errors.New(http.StatusText(w.status))
		}
	case <-time.After(80 * time.Millisecond):
	}
	return a, nil
}

func (d *httpHandlerDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

type pipeResponseWriter struct {
	conn   net.Conn
	hdr    http.Header
	status int
	once   bool
	ready  chan struct{}
}

func (w *pipeResponseWriter) Header() http.Header { return w.hdr }
func (w *pipeResponseWriter) WriteHeader(statusCode int) {
	if !w.once {
		w.once = true
		w.status = statusCode
		close(w.ready)
	}
}
func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	if !w.once {
		w.WriteHeader(200)
	}
	return w.conn.Write(p)
}
func (w *pipeResponseWriter) Flush() {}

func readDiagnosticEvents(t *testing.T, dir string) []map[string]any {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	var events []map[string]any
	for _, file := range files {
		b, e := os.ReadFile(file)
		if e != nil {
			continue
		}
		last := bytes.LastIndexByte(b, '\n')
		if last < 0 {
			continue
		}
		for _, line := range bytes.Split(b[:last], []byte{'\n'}) {
			if len(line) == 0 {
				continue
			}
			var event map[string]any
			if json.Unmarshal(line, &event) != nil {
				t.Fatal("invalid event")
			}
			events = append(events, event)
		}
	}
	return events
}

func TestDiagnosticsCorrelateAndRedactSecret(t *testing.T) {
	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	_, pub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	m, e := New(config.Client{
		Protocol:       "txwarp",
		ServerIP:       "127.0.0.1",
		Port:           19,
		Token:          base64.RawURLEncoding.EncodeToString(tokRaw),
		Transport:      "warp",
		WarpPublicKey:  pub,
		ConnectTimeout: 1,
	})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()

	dir := t.TempDir()
	l, e := diagnostics.New(dir, diagnostics.Options{})
	if e != nil {
		t.Fatal(e)
	}
	m.SetDiagnostics(l)

	ctx, trace := m.beginFlow(context.Background(), "slow.test:443", "http_connect", diagnostics.Owner{PID: 42, Name: "steam.exe", Matched: true})
	_, e = m.OpenTCP(ctx, "slow.test:443")
	if e == nil {
		t.Fatal("expected OpenTCP to unreachable port to fail")
	}
	secret := "NEVER_LOG_THIS_SECRET"
	trace.failure("origin_read", errors.New("https://private.example/file?token="+secret))
	trace.end()
	m.Close()
	l.Close()

	events := readDiagnosticEvents(t, dir)
	openFailed, ended := false, false
	for _, event := range events {
		b, _ := json.Marshal(event)
		if strings.Contains(string(b), secret) || strings.Contains(string(b), "?token=") {
			t.Fatal("raw error text leaked")
		}
		if event["connection_id"] != trace.id {
			continue
		}
		if event["target"] != "slow.test:443" || event["application"].(map[string]any)["process_name"] != "steam.exe" {
			t.Fatal("connection attribution lost")
		}
		switch event["event"] {
		case "connection_open_failed":
			openFailed = true
		case "connection_ended":
			ended = true
		}
	}
	if !openFailed || !ended {
		t.Fatalf("missing diagnostic events: openFailed=%v ended=%v", openFailed, ended)
	}
}

func TestHealthProbeRecoveryDoesNotChangeBusinessCounters(t *testing.T) {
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
		Dialer:     &httpHandlerDialer{handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var refuse atomic.Bool
	refuse.Store(true)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if refuse.Load() {
				_ = c.Close()
				continue
			}
			go func(raw net.Conn) {
				if !ws.TryHandleConn(srvCtx, &testPeekConn{Conn: raw}) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	m, err := New(config.Client{
		Protocol:       "txwarp",
		ServerIP:       "127.0.0.1",
		Port:           ln.Addr().(*net.TCPAddr).Port,
		Token:          tok,
		Transport:      "warp",
		WarpPublicKey:  pub,
		ConnectTimeout: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	dir := t.TempDir()
	l, err := diagnostics.New(dir, diagnostics.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m.SetDiagnostics(l)
	ctx, cancel := context.WithCancel(context.Background())
	wait := m.RunDiagnostics(ctx, 80*time.Millisecond)
	defer func() { cancel(); wait(); l.Close() }()

	waitEvent := func(name string) {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			for _, event := range readDiagnosticEvents(t, dir) {
				if event["event"] == name && event["transport"] == "txwarp" {
					return
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("missing %s", name)
	}
	waitEvent("path_probe_failed")
	refuse.Store(false)
	waitEvent("path_probe_recovered")
	if m.Stats.WarpStreams.Load() != 0 {
		t.Fatalf("health checks affected business stream counters: %d", m.Stats.WarpStreams.Load())
	}
}

func TestWarpDiagnosticsAndTLSGuardsDoNotPanic(t *testing.T) {
	tokRaw := make([]byte, 32)
	_, _ = rand.Read(tokRaw)
	_, pub, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(config.Client{
		Protocol:       "txwarp",
		ServerIP:       "127.0.0.1",
		Port:           19,
		Token:          base64.RawURLEncoding.EncodeToString(tokRaw),
		Transport:      "warp",
		WarpPublicKey:  pub,
		ConnectTimeout: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	dir := t.TempDir()
	l, err := diagnostics.New(dir, diagnostics.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m.SetDiagnostics(l)
	dctx, dcancel := context.WithCancel(context.Background())
	wait := m.RunDiagnostics(dctx, 100*time.Millisecond)
	time.Sleep(150 * time.Millisecond)
	dcancel()
	wait()
	l.Close()

	if _, err := m.warpClient(); err != nil {
		t.Fatalf("warpClient init failed: %v", err)
	}
	m.SetUplinkInterface(12, 0)
	if got := m.uplinkIfV4.Load(); got != 12 {
		t.Fatalf("expected dynamic uplinkIfV4=12, got %d", got)
	}
	_ = binary.BigEndian
}
