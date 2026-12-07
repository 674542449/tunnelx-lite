package hy2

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
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  k,
		Leaf:        leaf,
	}
	return cert, config.CertPinSHA256(leaf)
}

func TestHy2TCPUDPAuthAndCertPin(t *testing.T) {
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEchoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEchoConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpEchoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEchoConn.WriteToUDP(buf[:n], addr)
		}
	}()

	cert, pin := makeSelfSignedCert(t, "hy2.test.invalid")
	var active, uploaded, downloaded atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:        "127.0.0.1:0",
		Network:       "udp4",
		Password:      "secret-hy2-pass",
		Obfs:          "salamander",
		ObfsPassword:  "obfs-key-123",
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

	port := srv.Addr().(*net.UDPAddr).Port

	cli, err := NewClient(ClientConfig{
		ServerIP:     "127.0.0.1",
		Port:         port,
		Password:     "secret-hy2-pass",
		ServerName:   "hy2.test.invalid",
		PinSHA256:    pin,
		Obfs:         "salamander",
		ObfsPassword: "obfs-key-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. 测速认证
	rtt, err := cli.Probe(ctx)
	if err != nil || rtt <= 0 {
		t.Fatalf("Probe failed: rtt=%v err=%v", rtt, err)
	}

	// 2. 并发 TCP 转发
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := cli.OpenTCP(ctx, tcpEchoLn.Addr().String())
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			payload := bytes.Repeat([]byte{byte('A' + idx)}, 2048)
			if _, err := c.Write(payload); err != nil {
				errCh <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
				errCh <- errors.New("tcp echo mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// 3. 原生 UDP 转发
	us, err := cli.OpenUDP(ctx, udpEchoConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("OpenUDP failed: %v", err)
	}
	defer us.Close()
	msg := []byte("hello-hy2-native-udp-datagram")
	if err := us.Send(msg); err != nil {
		t.Fatalf("UDP Send failed: %v", err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
	defer rcancel()
	reply, err := us.Receive(rctx)
	if err != nil || !bytes.Equal(reply, msg) {
		t.Fatalf("UDP Receive mismatch: got=%q err=%v", reply, err)
	}

	// 4. 在线复用探活（0 新增 QUIC 握手）
	dialsBefore := cli.DialCount()
	hrtt, err := cli.CheckHealth(ctx)
	if err != nil || hrtt <= 0 {
		t.Fatalf("CheckHealth failed: rtt=%v err=%v", hrtt, err)
	}
	if cli.DialCount() != dialsBefore {
		t.Fatalf("expected CheckHealth to reuse live session, dials %d -> %d", dialsBefore, cli.DialCount())
	}

	// 5. 验证错误 PinSHA256 被安全拒绝
	_, wrongPin := makeSelfSignedCert(t, "other.invalid")
	badPinCli, err := NewClient(ClientConfig{
		ServerIP:     "127.0.0.1",
		Port:         port,
		Password:     "secret-hy2-pass",
		ServerName:   "hy2.test.invalid",
		PinSHA256:    wrongPin,
		Obfs:         "salamander",
		ObfsPassword: "obfs-key-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPinCli.Close()
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	defer pcancel()
	if _, err := badPinCli.Probe(pctx); err == nil {
		t.Fatal("expected mismatched CertPin to be rejected")
	} else {
		var cpe *config.CertPinError
		if !errors.As(err, &cpe) {
			t.Fatalf("expected CertPinError, got %T: %v", err, err)
		}
	}

	// 6. 验证错误密码被拒绝
	badPassCli, err := NewClient(ClientConfig{
		ServerIP:     "127.0.0.1",
		Port:         port,
		Password:     "wrong-password",
		ServerName:   "hy2.test.invalid",
		PinSHA256:    pin,
		Obfs:         "salamander",
		ObfsPassword: "obfs-key-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPassCli.Close()
	if _, err := badPassCli.Probe(pctx); err == nil {
		t.Fatal("expected wrong password to be rejected")
	}
}
