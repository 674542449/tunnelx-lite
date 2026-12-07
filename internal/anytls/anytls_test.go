package anytls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
)

type blockPort9Dialer struct{}

func (blockPort9Dialer) ResolveTarget(_ context.Context, host, target string) ([]net.IP, int) {
	_, port, _ := net.SplitHostPort(target)
	if port == "9" {
		return nil, 403
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 502
	}
	return []net.IP{ip}, 0
}

func (blockPort9Dialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), port))
}

func makeSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  k,
		Leaf:        leaf,
	}, config.CertPinSHA256(leaf)
}

func TestAnyTLSTCPReuseAuthAndCertPin(t *testing.T) {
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

	cert, pin := makeSelfSignedCert(t, "anytls.test.invalid")
	var active, uploaded, downloaded atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:        "127.0.0.1:0",
		Network:       "tcp4",
		Password:      "secret-anytls-pass",
		Certificates:  []tls.Certificate{cert},
		Dialer:        blockPort9Dialer{},
		ActiveCounter: &active,
		Uploaded:      &uploaded,
		Downloaded:    &downloaded,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	port := srv.Addr().(*net.TCPAddr).Port

	cli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       port,
		Password:   "secret-anytls-pass",
		ServerName: "anytls.test.invalid",
		PinSHA256:  pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if rtt, err := cli.Probe(ctx); err != nil || rtt <= 0 {
		t.Fatalf("Probe failed: rtt=%v err=%v", rtt, err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := cli.OpenTCP(ctx, echoLn.Addr().String())
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			payload := bytes.Repeat([]byte{byte('a' + idx)}, 2048)
			if _, err := c.Write(payload); err != nil {
				errCh <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
				errCh <- errors.New("anytls tcp echo mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	dialsBefore := cli.DialCount()
	if rtt, err := cli.CheckHealth(ctx); err != nil || rtt <= 0 {
		t.Fatalf("CheckHealth failed: rtt=%v err=%v", rtt, err)
	}
	if cli.DialCount() != dialsBefore {
		t.Fatalf("expected CheckHealth to reuse pooled AnyTLS session, dials %d -> %d", dialsBefore, cli.DialCount())
	}

	// 错误密码拒绝
	badPassCli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       port,
		Password:   "wrong-pass",
		ServerName: "anytls.test.invalid",
		PinSHA256:  pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPassCli.Close()
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	defer pcancel()
	if _, err := badPassCli.Probe(pctx); err == nil {
		t.Fatal("expected wrong password to fail")
	}

	// 错误 CertPin 拒绝
	_, badPin := makeSelfSignedCert(t, "wrong.invalid")
	badPinCli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       port,
		Password:   "secret-anytls-pass",
		ServerName: "anytls.test.invalid",
		PinSHA256:  badPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPinCli.Close()
	if _, err := badPinCli.Probe(pctx); err == nil {
		t.Fatal("expected wrong PinSHA256 to fail")
	} else {
		var cpe *config.CertPinError
		if !errors.As(err, &cpe) {
			t.Fatalf("expected CertPinError, got %T: %v", err, err)
		}
	}
}

func TestAnyTLSUpstreamEOFDoesNotStall30s(t *testing.T) {
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	go func() {
		for {
			c, err := srvLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\nfast-eof-body"))
			}(c)
		}
	}()

	cert, pin := makeSelfSignedCert(t, "anytls.eof.invalid")
	srv, err := NewServer(ServerConfig{
		Listen:       "127.0.0.1:0",
		Network:      "tcp4",
		Password:     "eof-test-pass",
		Certificates: []tls.Certificate{cert},
		Dialer:       blockPort9Dialer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       srv.Addr().(*net.TCPAddr).Port,
		Password:   "eof-test-pass",
		ServerName: "anytls.eof.invalid",
		PinSHA256:  pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	tctx, tcancel := context.WithTimeout(ctx, 3*time.Second)
	defer tcancel()
	started := time.Now()
	c, err := cli.OpenTCP(tctx, srvLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("expected clean fast EOF within 2s, got err=%v elapsed=%v", err, time.Since(started))
	}
	if string(body) != "HTTP/1.0 200 OK\r\n\r\nfast-eof-body" {
		t.Fatalf("unexpected body: %q (err=%v)", body, err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("expected EOF without 30s stall, took %v", elapsed)
	}
}
