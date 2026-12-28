package proxyclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startMockSOCKS5(t *testing.T, wantUser, wantPass string) (string, *atomic.Int64) {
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
				needAuth := wantUser != "" || wantPass != ""
				has00, has02 := false, false
				for _, m := range methods {
					if m == 0x00 {
						has00 = true
					}
					if m == 0x02 {
						has02 = true
					}
				}
				if needAuth {
					if !has02 {
						_, _ = conn.Write([]byte{0x05, 0xff})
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
				} else {
					if !has00 {
						_, _ = conn.Write([]byte{0x05, 0xff})
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || (req[1] != 0x01 && req[1] != 0x03) {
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
				port := binary.BigEndian.Uint16(portBuf[:])
				if req[1] == 0x03 {
					relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
					if err != nil {
						_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
						return
					}
					defer relay.Close()
					rport := uint16(relay.LocalAddr().(*net.UDPAddr).Port)
					rep := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, byte(rport >> 8), byte(rport)}
					if _, err := conn.Write(rep); err != nil {
						return
					}
					go func() {
						buf := make([]byte, 65535)
						for {
							n, clientAddr, err := relay.ReadFromUDP(buf)
							if err != nil {
								return
							}
							if n < 10 || buf[3] != 0x01 {
								continue
							}
							dstIP := net.IP(append([]byte(nil), buf[4:8]...))
							dstPort := int(binary.BigEndian.Uint16(buf[8:10]))
							up, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: dstIP, Port: dstPort})
							if err != nil {
								continue
							}
							_ = up.SetDeadline(time.Now().Add(3 * time.Second))
							if _, err := up.Write(buf[10:n]); err == nil {
								rb := make([]byte, 65535)
								if rn, err := up.Read(rb); err == nil {
									out := make([]byte, 10+rn)
									copy(out[:10], buf[:10])
									copy(out[10:], rb[:rn])
									_, _ = relay.WriteToUDP(out, clientAddr)
								}
							}
							_ = up.Close()
						}
					}()
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				target := net.JoinHostPort(host, net.JoinHostPort("", "")[:0]+func() string {
					return strings.TrimPrefix(net.JoinHostPort("", string([]byte{})), ":")
				}())
				_ = target
				up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconvItoa(int(port))), 5*time.Second)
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

func strconvItoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func startMockHTTPProxy(t *testing.T, wantUser, wantPass string, useTLS bool) (string, string, *atomic.Int64) {
	t.Helper()
	var ln net.Listener
	var err error
	var pinHex string
	if useTLS {
		certPEM, keyPEM, err := pki.SelfSigned([]string{"proxy.test.local"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		pinHex = config.CertPinSHA256(leaf)
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = ln.Close() })
	var connects atomic.Int64
	wantAuth := ""
	if wantUser != "" || wantPass != "" {
		wantAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if wantAuth != "" && req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				connects.Add(1)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), pinHex, &connects
}

func TestSOCKS5AuthProbeAndRelay(t *testing.T) {
	echoAddr := startEchoServer(t)
	s5Addr, connects := startMockSOCKS5(t, "alice", "s3cret!")

	// Wrong credentials -> *AuthError
	badClient, err := NewSOCKS5(SOCKS5Config{ServerAddr: s5Addr, Username: "alice", Password: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badClient.Probe(context.Background()); err == nil {
		t.Fatal("expected auth failure on bad password")
	} else {
		var authErr *AuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("expected *AuthError, got %T: %v", err, err)
		}
	}

	okClient, err := NewSOCKS5(SOCKS5Config{ServerAddr: s5Addr, Username: "alice", Password: "s3cret!"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := okClient.Probe(context.Background()); err != nil {
		t.Fatalf("Probe failed: %v", err)
	}
	conn, err := okClient.OpenTCP(context.Background(), echoAddr)
	if err != nil {
		t.Fatalf("OpenTCP failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello-socks5-relay")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	if connects.Load() != 1 {
		t.Fatalf("expected 1 CONNECT via SOCKS5, got %d", connects.Load())
	}

	// 验证 SOCKS5 UDP ASSOCIATE (cmd=0x03)
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, addr, err := udpEcho.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("S5UDP:"), b[:n]...), addr)
		}
	}()
	uCtx, uCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer uCancel()
	us, err := okClient.OpenUDP(uCtx, udpEcho.LocalAddr().String())
	if err != nil {
		t.Fatalf("OpenUDP failed: %v", err)
	}
	defer us.Close()
	if err := us.Send([]byte("hello-socks5-udp")); err != nil {
		t.Fatalf("SOCKS5 UDP Send failed: %v", err)
	}
	gotUDP, err := us.Receive(uCtx)
	if err != nil || string(gotUDP) != "S5UDP:hello-socks5-udp" {
		t.Fatalf("SOCKS5 UDP Receive mismatch: got=%q err=%v", gotUDP, err)
	}
}

func TestHTTPAndHTTPSConnectProbePinAndChain(t *testing.T) {
	echoAddr := startEchoServer(t)
	httpAddr, pinHex, httpConnects := startMockHTTPProxy(t, "u1", "p1", true)
	s5Addr, s5Connects := startMockSOCKS5(t, "", "")

	// Wrong pin rejected
	badPin, err := NewHTTP(HTTPConfig{
		ServerAddr:  httpAddr,
		Username:    "u1",
		Password:    "p1",
		TLS:         true,
		ServerName:  "proxy.test.local",
		PinSHA256:   strings.Repeat("0", 64),
		ProbeTarget: echoAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badPin.Probe(context.Background()); err == nil {
		t.Fatal("expected cert pin rejection")
	}

	// Wrong HTTP credentials -> 407 *AuthError
	badAuth, err := NewHTTP(HTTPConfig{
		ServerAddr:  httpAddr,
		Username:    "u1",
		Password:    "bad",
		TLS:         true,
		ServerName:  "proxy.test.local",
		PinSHA256:   pinHex,
		ProbeTarget: echoAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badAuth.Probe(context.Background()); err == nil {
		t.Fatal("expected HTTP 407")
	} else {
		var ae *AuthError
		if !errors.As(err, &ae) {
			t.Fatalf("expected *AuthError, got %T: %v", err, err)
		}
	}

	// 链式代理：HTTPS CONNECT (前置) -> 匿名 SOCKS5 (落地) -> Echo
	frontHTTP, err := NewHTTP(HTTPConfig{
		ServerAddr:  httpAddr,
		Username:    "u1",
		Password:    "p1",
		TLS:         true,
		ServerName:  "proxy.test.local",
		PinSHA256:   pinHex,
		ProbeTarget: s5Addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := frontHTTP.Probe(context.Background()); err != nil {
		t.Fatalf("front HTTP probe failed: %v", err)
	}
	landingS5, err := NewSOCKS5(SOCKS5Config{
		ServerAddr: s5Addr,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return frontHTTP.OpenTCP(ctx, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := landingS5.OpenTCP(context.Background(), echoAddr)
	if err != nil {
		t.Fatalf("chained OpenTCP failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("chained-https-to-socks5")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
	if httpConnects.Load() < 1 || s5Connects.Load() != 1 {
		t.Fatalf("expected both hops traversed: http=%d s5=%d", httpConnects.Load(), s5Connects.Load())
	}
}
