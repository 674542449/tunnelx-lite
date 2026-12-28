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
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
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

func (blockPort9Dialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
}

func (blockPort9Dialer) ListenTargetUDP() (*net.UDPConn, error) {
	return net.ListenUDP("udp4", nil)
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

func TestAnyTLSUoTv1Andv2UDP(t *testing.T) {
	startUDPEcho := func(prefix string) (*net.UDPConn, M.Socksaddr) {
		t.Helper()
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			b := make([]byte, 65535)
			for {
				n, addr, err := pc.ReadFromUDP(b)
				if err != nil {
					return
				}
				_, _ = pc.WriteToUDP(append([]byte(prefix), b[:n]...), addr)
			}
		}()
		ua := pc.LocalAddr().(*net.UDPAddr)
		return pc, M.SocksaddrFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(ua.Port))
	}

	echo1, dst1 := startUDPEcho("U1:")
	_, dst2 := startUDPEcho("U2:")

	cert, pin := makeSelfSignedCert(t, "anytls.udp.invalid")
	var uploaded, downloaded atomic.Int64
	srv, err := NewServer(ServerConfig{
		Listen:       "127.0.0.1:0",
		Network:      "tcp4",
		Password:     "udp-anytls-pass",
		Certificates: []tls.Certificate{cert},
		Dialer:       blockPort9Dialer{},
		Uploaded:     &uploaded,
		Downloaded:   &downloaded,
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
		Password:   "udp-anytls-pass",
		ServerName: "anytls.udp.invalid",
		PinSHA256:  pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	tctx, tcancel := context.WithTimeout(ctx, 5*time.Second)
	defer tcancel()

	// 1. UoT v2 connected via Client.OpenUDP
	us, err := cli.OpenUDP(tctx, echo1.LocalAddr().String())
	if err != nil {
		t.Fatalf("OpenUDP failed: %v", err)
	}
	for _, msg := range [][]byte{[]byte("hello-anytls-uot-v2"), bytes.Repeat([]byte("BIG"), 1024)} {
		if err := us.Send(msg); err != nil {
			t.Fatalf("OpenUDP Send failed: %v", err)
		}
		got, err := us.Receive(tctx)
		if err != nil || !bytes.Equal(got, append([]byte("U1:"), msg...)) {
			t.Fatalf("OpenUDP Receive mismatch: got=%d err=%v", len(got), err)
		}
	}
	_ = us.Close()

	// 2. UoT v2 unconnected Full-Cone (multi-target) + UoT v1 legacy
	ac, err := cli.ensureClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, isV2 := range []bool{true, false} {
		magic := uotMagicAddressV1
		if isV2 {
			magic = uotMagicAddressV2
		}
		st, err := ac.CreateProxy(tctx, M.Socksaddr{Fqdn: magic})
		if err != nil {
			t.Fatalf("CreateProxy(%s) failed: %v", magic, err)
		}
		if isV2 {
			hdr := buf.NewSize(1 + M.SocksaddrSerializer.AddrPortLen(M.SocksaddrFrom(netip.IPv4Unspecified(), 0)))
			_ = hdr.WriteByte(0) // isConnect = false
			_ = M.SocksaddrSerializer.WriteAddrPort(hdr, M.SocksaddrFrom(netip.IPv4Unspecified(), 0))
			if _, err := st.Write(hdr.Bytes()); err != nil {
				hdr.Release()
				st.Close()
				t.Fatal(err)
			}
			hdr.Release()
		}
		for _, tc := range []struct {
			dst  M.Socksaddr
			msg  string
			want string
		}{
			{dst1, "pkt-one", "U1:pkt-one"},
			{dst2, "pkt-two", "U2:pkt-two"},
		} {
			out := buf.NewSize(uotAddrParser.AddrPortLen(tc.dst) + 2 + len(tc.msg))
			_ = uotAddrParser.WriteAddrPort(out, tc.dst)
			binary.BigEndian.PutUint16(out.Extend(2), uint16(len(tc.msg)))
			_, _ = out.WriteString(tc.msg)
			if _, err := st.Write(out.Bytes()); err != nil {
				out.Release()
				st.Close()
				t.Fatal(err)
			}
			out.Release()

			_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
			from, err := uotAddrParser.ReadAddrPort(st)
			if err != nil {
				st.Close()
				t.Fatalf("read uot addr (v2=%v) failed: %v", isV2, err)
			}
			var plen uint16
			if err := binary.Read(st, binary.BigEndian, &plen); err != nil {
				st.Close()
				t.Fatal(err)
			}
			resp := make([]byte, plen)
			if _, err := io.ReadFull(st, resp); err != nil {
				st.Close()
				t.Fatal(err)
			}
			if from.Port != tc.dst.Port || string(resp) != tc.want {
				st.Close()
				t.Fatalf("uot (v2=%v) mismatch: from=%v got=%q want=%q", isV2, from, resp, tc.want)
			}
		}
		_ = st.Close()
	}

	if uploaded.Load() == 0 || downloaded.Load() == 0 {
		t.Fatalf("expected AnyTLS UDP traffic counters > 0, up=%d down=%d", uploaded.Load(), downloaded.Load())
	}
}
