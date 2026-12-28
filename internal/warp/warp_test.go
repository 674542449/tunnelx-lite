package warp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testPeekConn struct {
	net.Conn
	br *bufio.Reader
}

func newTestPeekConn(c net.Conn) *testPeekConn {
	return &testPeekConn{Conn: c, br: bufio.NewReaderSize(c, 4096)}
}

func (p *testPeekConn) Peek(n int) ([]byte, error) { return p.br.Peek(n) }
func (p *testPeekConn) Read(b []byte) (int, error) { return p.br.Read(b) }

type localTestDialer struct{}

func (localTestDialer) ResolveTarget(_ context.Context, host, _ string) ([]net.IP, int) {
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 502
	}
	return []net.IP{ip}, 0
}

func (localTestDialer) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), port))
}

func (localTestDialer) DialTargetUDP(ip net.IP, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
}

func randToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestClientInitEntropyAndZeroFixedMagic(t *testing.T) {
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := PublicKeyFromPrivate(privB64)
	if err != nil || gotPub != pubB64 {
		t.Fatalf("PublicKeyFromPrivate mismatch: %q vs %q (%v)", gotPub, pubB64, err)
	}
	if err := ValidatePublicKey(pubB64); err != nil {
		t.Fatal(err)
	}
	pub, _, err := parsePublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	tokHash := hashToken(randToken(t))

	const samples = 64
	packets := make([][]byte, samples)
	lengths := make(map[int]struct{})
	highBitSet := 0

	for i := 0; i < samples; i++ {
		cConn, sConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = cConn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = clientHandshake(cConn, pub, tokHash)
			_ = cConn.Close()
		}()
		buf := make([]byte, 1024)
		n, rerr := sConn.Read(buf)
		_ = sConn.Close()
		<-done
		if rerr != nil {
			t.Fatalf("sample %d read failed: %v", i, rerr)
		}
		pkt := append([]byte(nil), buf[:n]...)
		if len(pkt) < clientInitFixedLen+minClientPadLen || len(pkt) > clientInitFixedLen+maxClientPadLen {
			t.Fatalf("ClientInit length %d out of morphing bounds", len(pkt))
		}
		if pkt[0] == 0x16 && pkt[1] == 0x03 && pkt[2] <= 0x04 {
			t.Fatal("ClientInit collided with TLS record header")
		}
		lengths[len(pkt)] = struct{}{}
		// 检查线上的 X25519 公钥第 31 字节最高位（bit 7）已被随机化
		if pkt[clientSaltLen+31]&0x80 != 0 {
			highBitSet++
		}
		packets[i] = pkt
	}

	if len(lengths) < 16 {
		t.Fatalf("ClientInit padding lacked length diversity: only %d distinct lengths across %d handshakes", len(lengths), samples)
	}
	if highBitSet == 0 || highBitSet == samples {
		t.Fatalf("X25519 wire public key MSB randomization broken: highBitSet=%d/%d", highBitSet, samples)
	}

	// 验证前 88 字节固定头区间没有任何一个字节位置存在固定魔数常量
	for pos := 0; pos < clientInitFixedLen; pos++ {
		first := packets[0][pos]
		allSame := true
		for i := 1; i < samples; i++ {
			if packets[i][pos] != first {
				allSame = false
				break
			}
		}
		if allSame {
			t.Fatalf("detected fixed magic byte 0x%02x at offset %d across all %d packets", first, pos, samples)
		}
	}
}

func TestNonDestructiveDemuxAndReplayDefense(t *testing.T) {
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherPubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := randToken(t)
	srv, err := NewServer(ServerConfig{
		PrivateKey: privB64,
		Tokens:     []string{tok},
		Dialer:     localTestDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	assertUntouched := func(name string, payload []byte) {
		t.Helper()
		cSide, sSide := net.Pipe()
		go func() {
			_, _ = cSide.Write(payload)
			_ = cSide.Close()
		}()
		pc := newTestPeekConn(sSide)
		if srv.TryHandleConn(ctx, pc) {
			t.Fatalf("%s: TryHandleConn unexpectedly matched non-TXWarp payload", name)
		}
		rest, err := io.ReadAll(pc)
		_ = sSide.Close()
		if err != nil || !bytes.Equal(rest, payload) {
			t.Fatalf("%s: PeekConn bytes were mutated or consumed: got %d bytes, want %d (err=%v)", name, len(rest), len(payload), err)
		}
	}

	// 1. 明文 HTTP 请求（超过 88 字节）零字节损耗回落
	httpReq := []byte("GET /v1/index.html?probe=1 HTTP/1.1\r\nHost: cover.example.com\r\nUser-Agent: Mozilla/5.0 ActiveScanner\r\nAccept: */*\r\n\r\n")
	assertUntouched("HTTP-GET", httpReq)

	// 2. 随机 256 字节二进制乱码探针零字节损耗回落
	garbage := make([]byte, 256)
	_, _ = rand.Read(garbage)
	assertUntouched("Random-256B", garbage)

	// 3. 错误 Token 的 TXWarp 握手零字节损耗回落
	pub, _, _ := parsePublicKey(pubB64)
	captureClientInit := func(targetPub *ecdh.PublicKey, token string) []byte {
		cConn, sConn := net.Pipe()
		go func() {
			_ = cConn.SetDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = clientHandshake(cConn, targetPub, hashToken(token))
			_ = cConn.Close()
		}()
		buf := make([]byte, 1024)
		n, _ := sConn.Read(buf)
		_ = sConn.Close()
		return append([]byte(nil), buf[:n]...)
	}
	assertUntouched("Wrong-Token", captureClientInit(pub, randToken(t)))

	// 4. 错误服务端公钥的 TXWarp 握手零字节损耗回落
	otherPub, _, _ := parsePublicKey(otherPubB64)
	assertUntouched("Wrong-ServerPubKey", captureClientInit(otherPub, tok))

	// 5. 防重放测试：捕获合法 ClientInit，首次握手通过，原样重放第二次立即被无损拒绝
	var captured []byte
	c1, s1 := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		ciphers, err := clientHandshake(c1, pub, hashToken(tok))
		if err == nil && ciphers != nil {
			_ = c1.Close()
		}
		errCh <- err
	}()
	// 拦截并记录真实线上字节后转发给服务端
	tapC, tapS := net.Pipe()
	go func() {
		buf := make([]byte, 1024)
		n, err := s1.Read(buf)
		if err == nil {
			captured = append([]byte(nil), buf[:n]...)
			_, _ = tapC.Write(captured)
		}
		go func() { _, _ = io.Copy(tapC, s1); _ = tapC.Close() }()
		_, _ = io.Copy(s1, tapC)
		_ = s1.Close()
	}()
	pc1 := newTestPeekConn(tapS)
	if !srv.TryHandleConn(ctx, pc1) {
		t.Fatal("legitimate first ClientInit was rejected")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("legitimate clientHandshake failed: %v", err)
	}
	if len(captured) < clientInitFixedLen+minClientPadLen {
		t.Fatalf("captured ClientInit too short: %d", len(captured))
	}
	// 原包重放必须返回 false 且不消费任何字节
	assertUntouched("Replayed-ClientInit", captured)
}

func TestRecordCipherMaskingAndKeyRatchet(t *testing.T) {
	key := make([]byte, 32)
	mask := make([]byte, 32)
	_, _ = rand.Read(key)
	_, _ = rand.Read(mask)

	wCip, err := newRecordCipher(key, mask)
	if err != nil {
		t.Fatal(err)
	}
	rCip, err := newRecordCipher(key, mask)
	if err != nil {
		t.Fatal(err)
	}

	// 将 seq 推至密钥棘轮阈值前 2 条记录，验证跨棘轮边界无缝加解密
	wCip.seq = rekeyMaxRecords - 2
	rCip.seq = rekeyMaxRecords - 2

	var cipherScratch, plainScratch []byte
	for i := 0; i < 6; i++ {
		msg := []byte(fmt.Sprintf("ratchet-record-%d-payload", i))
		wire, err := wCip.sealRecord(nil, msg, true)
		if err != nil {
			t.Fatal(err)
		}
		// 确认线上前 4 字节不等于明文长度头 [flags, padLen, lenHi, lenLo]
		if wire[2] == 0 && wire[3] == byte(len(msg)) {
			t.Fatal("record header length was not masked")
		}
		got, err := rCip.readRecord(bytes.NewReader(wire), &cipherScratch, &plainScratch)
		if err != nil {
			t.Fatalf("readRecord across ratchet failed at i=%d: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("decrypted mismatch at i=%d: got %q want %q", i, got, msg)
		}
	}
	if wCip.epoch != 1 || rCip.epoch != 1 {
		t.Fatalf("expected both ciphers to advance to epoch 1, got write=%d read=%d", wCip.epoch, rCip.epoch)
	}
}

func TestMultiplexedStripesFastOpenFlowControlAndUDP(t *testing.T) {
	// 1. 启动本地 TCP Echo 上游
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		for {
			c, err := tcpEcho.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. 启动本地 UDP Echo 上游（支持大包）
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()

	// 3. 启动 TXWarp Server
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := randToken(t)
	var upBytes, downBytes, activeConns atomic.Int64
	wsrv, err := NewServer(ServerConfig{
		PrivateKey:    privB64,
		Tokens:        []string{tok},
		Dialer:        localTestDialer{},
		ActiveCounter: &activeConns,
		Uploaded:      &upBytes,
		Downloaded:    &downBytes,
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				pc := newTestPeekConn(raw)
				if !wsrv.TryHandleConn(ctx, pc) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	srvPort := ln.Addr().(*net.TCPAddr).Port
	cli, err := NewClient(ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           srvPort,
		Token:          tok,
		PublicKey:      pubB64,
		Stripes:        4,
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 4. Probe 独立测速
	pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
	defer pcancel()
	if rtt, err := cli.Probe(pctx); err != nil || rtt <= 0 {
		t.Fatalf("Probe failed: rtt=%v err=%v", rtt, err)
	}

	// 5. 单流 6 MiB 吞吐测试（超过 4 MiB 初始流控窗口，验证 frameWindow 自动回补）
	bigPayload := make([]byte, 6<<20)
	_, _ = rand.Read(bigPayload)
	stBig, err := cli.OpenStream(pctx, tcpEcho.Addr().String(), true)
	if err != nil {
		t.Fatal(err)
	}
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := stBig.Write(bigPayload)
		_ = stBig.CloseWrite()
		writeErrCh <- werr
	}()
	gotBig, err := io.ReadAll(stBig)
	_ = stBig.Close()
	if err != nil || !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("6 MiB flow-controlled stream mismatch: got=%d err=%v", len(gotBig), err)
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("6 MiB write failed: %v", werr)
	}

	// 6. 12 路并发流（混合标准 OpenStream 与 0-RTT OpenStreamFast），验证多条带自动扩容并发分流
	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	chunk := make([]byte, 256<<10)
	_, _ = rand.Read(chunk)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			waitAck := idx%2 == 0
			st, oerr := cli.OpenStream(pctx, tcpEcho.Addr().String(), waitAck)
			if oerr != nil {
				errCh <- oerr
				return
			}
			defer st.Close()
			go func() {
				_, _ = st.Write(chunk)
				_ = st.CloseWrite()
			}()
			back, rerr := io.ReadAll(st)
			if rerr != nil || !bytes.Equal(back, chunk) {
				errCh <- fmt.Errorf("worker %d mismatch len=%d err=%v", idx, len(back), rerr)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	if cli.DialCount() < 2 {
		t.Fatalf("expected multi-stripe auto-scaling to dial >=2 carriers under concurrent load, got %d", cli.DialCount())
	}

	// 7. 原生 UDP 数据报通道（包含 16 KiB 大包原子收发）
	udpTarget := net.JoinHostPort("127.0.0.1", strconv.Itoa(udpEcho.LocalAddr().(*net.UDPAddr).Port))
	us, err := cli.OpenUDP(pctx, udpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer us.Close()
	for _, sz := range []int{53, 1400, 16384} {
		pkt := make([]byte, sz)
		_, _ = rand.Read(pkt)
		if err := us.Send(pkt); err != nil {
			t.Fatalf("UDP Send(%d) failed: %v", sz, err)
		}
		echoed, err := us.Receive(pctx)
		if err != nil || !bytes.Equal(echoed, pkt) {
			t.Fatalf("UDP Receive(%d) mismatch: got=%d err=%v", sz, len(echoed), err)
		}
	}

	// 8. 网络切换 ResetCarriers 后无缝重连恢复
	cli.ResetCarriers()
	stAfter, err := cli.OpenStream(pctx, tcpEcho.Addr().String(), false)
	if err != nil {
		t.Fatalf("OpenStream after ResetCarriers failed: %v", err)
	}
	_, _ = stAfter.Write([]byte("recovered"))
	_ = stAfter.CloseWrite()
	recBack, err := io.ReadAll(stAfter)
	_ = stAfter.Close()
	if err != nil || string(recBack) != "recovered" {
		t.Fatalf("echo after ResetCarriers failed: %q %v", recBack, err)
	}

	if upBytes.Load() == 0 || downBytes.Load() == 0 {
		t.Fatalf("traffic counters not recorded: up=%d down=%d", upBytes.Load(), downBytes.Load())
	}
}

func TestStaggeredHappyEyeballsAndColdBurstCoalescing(t *testing.T) {
	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := randToken(t)
	wsrv, err := NewServer(ServerConfig{
		PrivateKey: privB64,
		Tokens:     []string{tok},
		Dialer:     localTestDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			if n == 1 {
				// 模拟跨境首条 TCP 五元组丢包黑洞（接收连接但永不返回 ServerInit）
				t.Cleanup(func() { _ = c.Close() })
				continue
			}
			go func(raw net.Conn) {
				pc := newTestPeekConn(raw)
				if !wsrv.TryHandleConn(ctx, pc) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	cli, err := NewClient(ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           ln.Addr().(*net.TCPAddr).Port,
		Token:          tok,
		PublicKey:      pubB64,
		Stripes:        4,
		ConnectTimeout: 6 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 16 个并发调用同时在空连接池上触发建连：验证单航班合并（不爆发 16 路握手）+ 1.4s 错峰竞速自动绕过黑洞
	const callers = 16
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
			defer ccancel()
			if _, err := cli.EnsureSession(cctx); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("EnsureSession failed under dropped first conn: %v", e)
	}
	elapsed := time.Since(start)
	if elapsed < 1200*time.Millisecond || elapsed > 3500*time.Millisecond {
		t.Fatalf("expected Happy-Eyeballs recovery around ~1.4s, got %v", elapsed)
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected cold burst coalescing + Happy-Eyeballs to open exactly 2 TCP conns (1 blackholed + 1 winner), got %d", got)
	}
	if cli.DialCount() != 1 {
		t.Fatalf("expected exactly 1 completed session dial, got %d", cli.DialCount())
	}
}

func TestWarpOverRealityFramingAndProbeReuse(t *testing.T) {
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

	privB64, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := randToken(t)
	wsrv, err := NewServer(ServerConfig{
		PrivateKey: privB64,
		Tokens:     []string{tok},
		Dialer:     localTestDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 模拟经由 REALITY 握手分流器消费首字节 0x57 后的服务端转交路径
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				var first [1]byte
				if _, err := io.ReadFull(raw, first[:]); err != nil || first[0] != realityPrefaceMagic {
					_ = raw.Close()
					return
				}
				wsrv.HandleRealityConn(ctx, raw)
			}(c)
		}
	}()

	srvAddr := ln.Addr().String()
	var dialCalls atomic.Int64
	cli, err := NewClient(ClientConfig{
		ServerIP: "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Token:    tok,
		Stripes:  2,
		RealityDialer: func(dctx context.Context) (net.Conn, error) {
			dialCalls.Add(1)
			var d net.Dialer
			return d.DialContext(dctx, "tcp", srvAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 并发打开多条流（含 0-RTT fast open）验证无双重加密长帧承载
	const numStreams = 6
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st, err := cli.OpenStream(ctx, echoLn.Addr().String(), id%2 == 0)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			msg := bytes.Repeat([]byte{byte('a' + id)}, 4096)
			if _, err := st.Write(msg); err != nil {
				errCh <- err
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, msg) {
				errCh <- fmt.Errorf("stream %d echo mismatch: err=%v len=%d", id, err, len(got))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// PingOrProbe 必须复用已有活跃条带，绝不新增底层拨号
	dialsBeforeProbe := cli.DialCount()
	rawCallsBeforeProbe := dialCalls.Load()
	for i := 0; i < 5; i++ {
		rtt, err := cli.PingOrProbe(ctx)
		if err != nil || rtt <= 0 {
			t.Fatalf("PingOrProbe(%d) failed: rtt=%v err=%v", i, rtt, err)
		}
	}
	if cli.DialCount() != dialsBeforeProbe || dialCalls.Load() != rawCallsBeforeProbe {
		t.Fatalf("PingOrProbe created extra dials: dials %d->%d raw %d->%d", dialsBeforeProbe, cli.DialCount(), rawCallsBeforeProbe, dialCalls.Load())
	}

	// 验证 TXWarp over REALITY 同样完整支持并发 UDP 数据报收发（含 8 KiB 大包）
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()
	udpTarget := udpEcho.LocalAddr().String()
	var udpWG sync.WaitGroup
	udpErrCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		udpWG.Add(1)
		go func(idx int) {
			defer udpWG.Done()
			uctx, ucancel := context.WithTimeout(ctx, 5*time.Second)
			defer ucancel()
			us, err := cli.OpenUDP(uctx, udpTarget)
			if err != nil {
				udpErrCh <- err
				return
			}
			defer us.Close()
			pkt := bytes.Repeat([]byte{byte('A' + idx)}, 2048*(idx+1))
			if err := us.Send(pkt); err != nil {
				udpErrCh <- err
				return
			}
			got, err := us.Receive(uctx)
			if err != nil || !bytes.Equal(got, pkt) {
				udpErrCh <- fmt.Errorf("reality warp udp %d mismatch: got=%d err=%v", idx, len(got), err)
			}
		}(i)
	}
	udpWG.Wait()
	close(udpErrCh)
	for err := range udpErrCh {
		t.Fatal(err)
	}

	// 验证错误 Token 在 RealityPreface 阶段被明确拒绝
	badCli, err := NewClient(ClientConfig{
		ServerIP: "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Token:    randToken(t),
		RealityDialer: func(dctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "tcp", srvAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badCli.Close()
	if _, err := badCli.EnsureSession(ctx); err == nil {
		t.Fatal("expected mismatched token to be rejected in HandleRealityConn")
	}
}

func TestWarpDialExponentialBackoffAndReset(t *testing.T) {
	var attempts atomic.Int64
	cli, err := NewClient(ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           1,
		Token:          randToken(t),
		ConnectTimeout: time.Second,
		RealityDialer: func(ctx context.Context) (net.Conn, error) {
			attempts.Add(1)
			return nil, fmt.Errorf("simulated dial failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	// 首次失败后将触发 500ms 退避窗口，400ms 内多次 pickSession 调用只能实际拨号 1 次
	for i := 0; i < 4; i++ {
		if _, err := cli.pickSession(ctx); err == nil {
			t.Fatal("expected dial failure")
		}
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected exponential backoff to suppress immediate retries during 500ms window, got %d dial attempts", got)
	}

	// EnsureSession / ResetCarriers 会清零退避窗口，允许用户主动重连立即发起拨号
	cli.ResetCarriers()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	_, _ = cli.EnsureSession(ctx2)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected ResetCarriers+EnsureSession to bypass backoff immediately (attempts=2), got %d", got)
	}
}

func TestClientPingOrProbeSkipsStalledStripe(t *testing.T) {
	prevTimeout := pingWaitTimeout
	pingWaitTimeout = 150 * time.Millisecond
	t.Cleanup(func() { pingWaitTimeout = prevTimeout })

	privB64, pubB64, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := randToken(t)
	wsrv, err := NewServer(ServerConfig{
		PrivateKey: privB64,
		Tokens:     []string{tok},
		Dialer:     localTestDialer{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(raw net.Conn) {
				pc := newTestPeekConn(raw)
				if !wsrv.TryHandleConn(ctx, pc) {
					_ = raw.Close()
				}
			}(c)
		}
	}()

	cli, err := NewClient(ClientConfig{
		ServerIP:       "127.0.0.1",
		Port:           ln.Addr().(*net.TCPAddr).Port,
		Token:          tok,
		PublicKey:      pubB64,
		Stripes:        2,
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	healthySess, err := cli.EnsureSession(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// 构造一条只吞包不回 Pong 的半开黑洞条带并置于候选列表首位，验证单条带超时后能平滑切到健康条带
	cliConn, srvConn := net.Pipe()
	defer srvConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, srvConn)
	}()
	stalledSess := newSession(cliConn, nil, true, nil, nil, nil)
	defer stalledSess.Close()

	cli.mu.Lock()
	cli.stripes = []*Session{stalledSess, healthySess}
	cli.mu.Unlock()

	pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
	defer pcancel()
	rtt, err := cli.PingOrProbe(pctx)
	if err != nil || rtt <= 0 {
		t.Fatalf("expected PingOrProbe to skip stalled stripe and succeed via healthy stripe, got rtt=%v err=%v", rtt, err)
	}
	if !stalledSess.IsClosed() {
		t.Fatal("expected stalled stripe to be closed after pingWaitTimeout")
	}
	if accepted.Load() != 1 || cli.DialCount() != 1 {
		t.Fatalf("expected zero extra dials during PingOrProbe recovery, accepted=%d dials=%d", accepted.Load(), cli.DialCount())
	}
}
