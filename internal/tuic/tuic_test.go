package tuic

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
	"fmt"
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

func TestTUICv5TCPUDPModesAuthAndPin(t *testing.T) {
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

	uuidStr := "12345678-1234-4123-8123-1234567890ab"
	cert, pin := makeSelfSignedCert(t, "tuic.test.invalid")
	var active, uploaded, downloaded atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:        "127.0.0.1:0",
		Network:       "udp4",
		UUID:          uuidStr,
		Password:      "secret-tuic-pass",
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

	for _, mode := range []string{"native", "quic"} {
		t.Run("udp_mode_"+mode, func(t *testing.T) {
			cli, err := NewClient(ClientConfig{
				ServerIP:     "127.0.0.1",
				Port:         port,
				UUID:         uuidStr,
				Password:     "secret-tuic-pass",
				ServerName:   "tuic.test.invalid",
				PinSHA256:    pin,
				UDPRelayMode: mode,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			if rtt, err := cli.Probe(ctx); err != nil || rtt <= 0 {
				t.Fatalf("Probe failed: rtt=%v err=%v", rtt, err)
			}

			var wg sync.WaitGroup
			errCh := make(chan error, 3)
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					c, err := cli.OpenTCP(ctx, tcpEchoLn.Addr().String())
					if err != nil {
						errCh <- err
						return
					}
					defer c.Close()
					payload := bytes.Repeat([]byte{byte('T' + idx)}, 2048)
					if _, err := c.Write(payload); err != nil {
						errCh <- err
						return
					}
					got := make([]byte, len(payload))
					if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
						errCh <- fmt.Errorf("tcp echo mismatch: %v", err)
					}
				}(i)
			}
			wg.Wait()
			close(errCh)
			for e := range errCh {
				t.Fatal(e)
			}

			us, err := cli.OpenUDP(ctx, udpEchoConn.LocalAddr().String())
			if err != nil {
				t.Fatalf("OpenUDP failed: %v", err)
			}
			// 发送大于单个 QUIC datagram MTU 的载荷以同时验证 native 模式分片重组
			msg := bytes.Repeat([]byte("TUICv5-UDP-FRAG-"), 120)
			if err := us.Send(msg); err != nil {
				t.Fatalf("UDP Send failed: %v", err)
			}
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			reply, err := us.Receive(rctx)
			rcancel()
			if err != nil || !bytes.Equal(reply, msg) {
				t.Fatalf("UDP Receive mismatch (%s): got=%d err=%v", mode, len(reply), err)
			}
			_ = us.Close()

			// 在线复用探活（0 新增握手）
			dialsBefore := cli.DialCount()
			hrtt, err := cli.CheckHealth(ctx)
			if err != nil || hrtt <= 0 {
				t.Fatalf("CheckHealth failed: rtt=%v err=%v", hrtt, err)
			}
			if cli.DialCount() != dialsBefore {
				t.Fatalf("expected CheckHealth reuse, dials %d -> %d", dialsBefore, cli.DialCount())
			}
		})
	}

	// 错误 PinSHA256 拒绝
	_, badPin := makeSelfSignedCert(t, "wrong.invalid")
	badPinCli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       port,
		UUID:       uuidStr,
		Password:   "secret-tuic-pass",
		ServerName: "tuic.test.invalid",
		PinSHA256:  badPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPinCli.Close()
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	defer pcancel()
	if _, err := badPinCli.Probe(pctx); err == nil {
		t.Fatal("expected bad PinSHA256 to fail")
	} else {
		var cpe *config.CertPinError
		if !errors.As(err, &cpe) {
			t.Fatalf("expected CertPinError, got %T: %v", err, err)
		}
	}

	// 错误密码拒绝
	badPassCli, err := NewClient(ClientConfig{
		ServerIP:   "127.0.0.1",
		Port:       port,
		UUID:       uuidStr,
		Password:   "wrong-password",
		ServerName: "tuic.test.invalid",
		PinSHA256:  pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPassCli.Close()
	if _, err := badPassCli.Probe(pctx); err == nil {
		t.Fatal("expected wrong password to fail")
	}
}

func TestFragReassemblerCapsTotalLenAndClearsDeadEntry(t *testing.T) {
	r := newFragReassembler()
	bigChunk := make([]byte, 35000)
	if _, _, ok := r.push(&udpPacketHeader{assocID: 1, pktID: 1, fragTotal: 2, fragID: 0, target: "1.1.1.1:53", payload: bigChunk}); ok {
		t.Fatal("expected incomplete fragment push to wait")
	}
	if _, _, ok := r.push(&udpPacketHeader{assocID: 1, pktID: 1, fragTotal: 2, fragID: 1, payload: bigChunk}); ok {
		t.Fatal("expected fragment exceeding 65507 bytes to be rejected")
	}
	if len(r.entries) != 0 {
		t.Fatalf("expected oversized fragment entry to be evicted, got %d entries", len(r.entries))
	}

	// 缺失 fragID=0 target 的完整分片组应当立即清理避免死条目残留
	r.push(&udpPacketHeader{assocID: 2, pktID: 9, fragTotal: 2, fragID: 1, payload: []byte("abc")})
	if _, _, ok := r.push(&udpPacketHeader{assocID: 2, pktID: 9, fragTotal: 2, fragID: 0, target: "", payload: []byte("def")}); ok {
		t.Fatal("expected missing-target fragment set to fail")
	}
	if len(r.entries) != 0 {
		t.Fatalf("expected dead missing-target entry to be deleted, got %d entries", len(r.entries))
	}
}
