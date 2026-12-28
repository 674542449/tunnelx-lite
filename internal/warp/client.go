package warp

import (
	"context"
	"crypto/ecdh"
	"errors"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultStripes         = 4
	prewarmStripes         = 2
	readIdleInterval       = 25 * time.Second
	warpHappyEyeballsDelay = 1400 * time.Millisecond
)

var pingWaitTimeout = 5 * time.Second

type warpDial struct {
	done   chan struct{}
	cancel context.CancelFunc
	sess   *Session
	err    error
}

// ClientConfig 配置 TXWarp 客户端多条带自适应连接池。
type ClientConfig struct {
	ServerIP       string
	TargetHost     string
	Port           int
	Token          string
	PublicKey      string // 服务端静态 X25519 公钥（base64url，未启用 RealityDialer 时必填）
	Stripes        int    // 最大并发 TCP 条带数（默认 4，消除 TCP 队头阻塞）
	ConnectTimeout time.Duration
	LocalAddr      net.Addr
	Control        func(network, address string, c syscall.RawConn) error
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	RealityDialer  func(ctx context.Context) (net.Conn, error)
}

// Client 管理一组并发的 TXWarp 加密 TCP 条带会话（Striped Multi-Carrier Pool）。
type Client struct {
	cfg       ClientConfig
	srvPub    *ecdh.PublicKey
	tokHash   [32]byte
	maxStripe int

	mu         sync.Mutex
	stripes    []*Session
	inflight   *warpDial
	epoch      uint64
	cursor     uint64
	failStreak int
	nextDialAt time.Time
	growing    bool
	closed     bool
	closedCh   chan struct{}
	runCtx     context.Context
	runCancel  context.CancelFunc
	dials      atomic.Int64
}

func warpDialBackoff(streak int) time.Duration {
	switch {
	case streak <= 0:
		return 0
	case streak == 1:
		return 500 * time.Millisecond
	case streak == 2:
		return 1 * time.Second
	case streak == 3:
		return 2 * time.Second
	case streak == 4:
		return 5 * time.Second
	default:
		return 10 * time.Second
	}
}

func NewClient(cfg ClientConfig) (*Client, error) {
	hasHost := cfg.ServerIP != "" || (cfg.DialContext != nil && cfg.TargetHost != "")
	if !hasHost || cfg.Port < 1 || cfg.Port > 65535 || cfg.Token == "" {
		return nil, errors.New("invalid TXWarp client endpoint or token")
	}
	var pub *ecdh.PublicKey
	if cfg.RealityDialer == nil || cfg.PublicKey != "" {
		var err error
		pub, _, err = parsePublicKey(cfg.PublicKey)
		if err != nil {
			return nil, err
		}
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	stripes := cfg.Stripes
	if stripes <= 0 {
		stripes = defaultStripes
	}
	if stripes > 16 {
		stripes = 16
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:       cfg,
		srvPub:    pub,
		tokHash:   hashToken(cfg.Token),
		maxStripe: stripes,
		closedCh:  make(chan struct{}),
		runCtx:    runCtx,
		runCancel: runCancel,
	}
	go c.healthLoop()
	return c, nil
}

func (c *Client) DialCount() int64 { return c.dials.Load() }

// Prewarm 在后台预先建立备用 TXWarp 条带，使后续并发网页请求与视频分片达到 0ms 建流延迟。
func (c *Client) Prewarm() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	epoch := c.epoch
	want := min(prewarmStripes, c.maxStripe) - len(c.stripes)
	c.mu.Unlock()
	for i := 0; i < want; i++ {
		go func() {
			ctx, cancel := context.WithTimeout(c.runCtx, c.cfg.ConnectTimeout)
			defer cancel()
			sess, err := c.dialSession(ctx)
			if err != nil {
				return
			}
			c.mu.Lock()
			if c.closed || c.epoch != epoch || len(c.stripes) >= c.maxStripe {
				c.mu.Unlock()
				_ = sess.Close()
				return
			}
			c.stripes = append(c.stripes, sess)
			c.mu.Unlock()
		}()
	}
}

// EnsureSession 确保至少一条 TXWarp 条带已完成握手认证（显式调用清除退避窗口，立即发起拨号）。
func (c *Client) EnsureSession(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	c.failStreak = 0
	c.nextDialAt = time.Time{}
	c.mu.Unlock()
	return c.pickSession(ctx)
}

// Probe 建立一条独立的探测连接完成握手与加密 Ping，精确测量延迟且不干扰现有业务流。
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	sess, err := c.dialSession(ctx)
	if err != nil {
		return 0, err
	}
	defer sess.Close()
	return sess.Ping(ctx)
}

// PingOrProbe 优先复用池中现有活跃条带执行 Ping 探活（零新增 TCP/TLS 握手），
// 仅在池中无存活条带时按连接池策略新建并保留条带。
func (c *Client) PingOrProbe(ctx context.Context) (time.Duration, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	var candidates []*Session
	for _, s := range c.stripes {
		if !s.IsDraining() {
			candidates = append(candidates, s)
		}
	}
	c.mu.Unlock()

	for i, s := range candidates {
		perTimeout := pingWaitTimeout
		if len(candidates) > 1 {
			if rem := len(candidates) - i; rem > 1 {
				if dl, ok := ctx.Deadline(); ok {
					budget := time.Until(dl) / time.Duration(rem)
					if budget > 400*time.Millisecond && budget < perTimeout {
						perTimeout = budget
					}
				} else if perTimeout > 2*time.Second {
					perTimeout = 2 * time.Second
				}
			}
		}
		pingCtx, cancel := context.WithTimeout(ctx, perTimeout)
		rtt, err := s.Ping(pingCtx)
		cancel()
		if err == nil {
			return rtt, nil
		}
		_ = s.Close()
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
	}

	sess, err := c.pickSession(ctx)
	if err != nil {
		return 0, err
	}
	rtt, err := sess.Ping(ctx)
	if err != nil {
		_ = sess.Close()
		return 0, err
	}
	return rtt, nil
}

// ResetCarriers 在物理网络切换（如 Wi-Fi <-> 5G 或 TUN 绑定物理网卡）后将旧条带置为关闭，迫使新流量立即走新网卡重建。
func (c *Client) ResetCarriers() {
	c.mu.Lock()
	c.epoch++
	c.failStreak = 0
	c.nextDialAt = time.Time{}
	if c.inflight != nil {
		c.inflight.cancel()
		c.inflight = nil
	}
	old := c.stripes
	c.stripes = nil
	c.mu.Unlock()
	for _, s := range old {
		_ = s.Close()
	}
}

func (c *Client) OpenStream(ctx context.Context, target string, waitAck bool) (*Stream, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.pickSession(ctx)
		if err != nil {
			return nil, err
		}
		st, err := sess.OpenStream(ctx, target, waitAck)
		if err == nil {
			return st, nil
		}
		var oe *OpenStreamError
		if errors.As(err, &oe) || ctx.Err() != nil {
			return nil, err
		}
		if attempt == 0 && sess.IsDraining() {
			continue
		}
		return nil, err
	}
	return nil, net.ErrClosed
}

func (c *Client) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.pickSession(ctx)
		if err != nil {
			return nil, err
		}
		us, err := sess.OpenUDP(ctx, target)
		if err == nil {
			return us, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		if attempt == 0 && sess.IsDraining() {
			continue
		}
		return nil, err
	}
	return nil, net.ErrClosed
}

func (c *Client) pickSession(ctx context.Context) (*Session, error) {
	for round := 0; round < 3; round++ {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		kept := c.stripes[:0]
		for _, s := range c.stripes {
			if !s.IsDraining() {
				kept = append(kept, s)
			}
		}
		c.stripes = kept

		if len(c.stripes) > 0 {
			start := int(c.cursor % uint64(len(c.stripes)))
			c.cursor++
			order := make([]*Session, 0, len(c.stripes))
			order = append(order, c.stripes[start:]...)
			order = append(order, c.stripes[:start]...)
			sort.SliceStable(order, func(i, j int) bool {
				return order[i].ActiveStreams() < order[j].ActiveStreams()
			})
			chosen := order[0]
			// 当选中的最小负载条带已经有并发流，且尚未达到条带上限时，后台异步扩容新条带分摊负载
			if chosen.ActiveStreams() > 0 && len(c.stripes) < c.maxStripe && !c.growing && time.Now().After(c.nextDialAt) {
				c.growing = true
				go c.growStripe(c.epoch)
			}
			c.mu.Unlock()
			return chosen, nil
		}

		// 当池为空时合并并发建连请求，避免浏览器/TUN 瞬间突发数十个流同时发起 TCP 握手触发运营商限流或产生游离连接
		if c.inflight != nil {
			wait := c.inflight
			c.mu.Unlock()
			select {
			case <-wait.done:
				if wait.err != nil {
					if errors.Is(wait.err, errCarrierReset) && ctx.Err() == nil {
						continue
					}
					return nil, wait.err
				}
				return wait.sess, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		if waitDur := time.Until(c.nextDialAt); waitDur > 0 {
			c.mu.Unlock()
			t := time.NewTimer(waitDur)
			select {
			case <-t.C:
				continue
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-c.closedCh:
				t.Stop()
				return nil, net.ErrClosed
			}
		}

		dialCtx, cancel := context.WithTimeout(context.Background(), c.cfg.ConnectTimeout)
		wait := &warpDial{done: make(chan struct{}), cancel: cancel}
		epoch := c.epoch
		allowRace := c.failStreak < 2
		c.inflight = wait
		c.mu.Unlock()

		go func() {
			sess, err := c.dialSessionWithRace(dialCtx, allowRace)
			cancel()

			c.mu.Lock()
			if c.inflight == wait {
				c.inflight = nil
			}
			if err != nil {
				if !c.closed && c.epoch != epoch {
					err = errCarrierReset
				} else if !c.closed {
					c.failStreak++
					c.nextDialAt = time.Now().Add(warpDialBackoff(c.failStreak))
				}
				c.mu.Unlock()
				wait.err = err
				close(wait.done)
				return
			}
			if c.closed {
				c.mu.Unlock()
				_ = sess.Close()
				wait.err = net.ErrClosed
				close(wait.done)
				return
			}
			if c.epoch != epoch {
				c.mu.Unlock()
				_ = sess.Close()
				wait.err = errCarrierReset
				close(wait.done)
				return
			}
			c.failStreak = 0
			c.nextDialAt = time.Time{}
			if len(c.stripes) < c.maxStripe {
				c.stripes = append(c.stripes, sess)
				c.mu.Unlock()
				wait.sess = sess
				close(wait.done)
				return
			}
			existing := c.stripes[0]
			c.mu.Unlock()
			_ = sess.Close()
			wait.sess = existing
			close(wait.done)
		}()

		select {
		case <-wait.done:
			if wait.err != nil {
				if errors.Is(wait.err, errCarrierReset) && ctx.Err() == nil {
					continue
				}
				return nil, wait.err
			}
			return wait.sess, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, net.ErrClosed
}

var errCarrierReset = errors.New("TXWarp carrier reset during dial")

func (c *Client) growStripe(epoch uint64) {
	ctx, cancel := context.WithTimeout(c.runCtx, c.cfg.ConnectTimeout)
	sess, err := c.dialSession(ctx)
	cancel()

	c.mu.Lock()
	c.growing = false
	if err != nil {
		if !c.closed && c.epoch == epoch {
			c.failStreak++
			c.nextDialAt = time.Now().Add(warpDialBackoff(c.failStreak))
		}
		c.mu.Unlock()
		return
	}
	if c.closed || c.epoch != epoch || len(c.stripes) >= c.maxStripe {
		c.mu.Unlock()
		_ = sess.Close()
		return
	}
	c.stripes = append(c.stripes, sess)
	c.mu.Unlock()
}

// dialSession 采用错峰竞速拨号（Staggered Happy-Eyeballs）：首条连接若因跨境丢包或临时五元组限流卡住超过 1.4s，
// 自动在全新源端口上并发发起第二条候选握手，取最先完成者并立即回收另一条，消除单次丢包导致的 5s-12s 连接失败。
func (c *Client) dialSession(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	allowRace := c.failStreak < 2
	c.mu.Unlock()
	return c.dialSessionWithRace(ctx, allowRace)
}

func (c *Client) dialSessionWithRace(ctx context.Context, allowRace bool) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !allowRace {
		return c.dialSessionOnce(ctx)
	}
	type dialOutcome struct {
		sess *Session
		err  error
	}
	out := make(chan dialOutcome, 2)
	var claimed atomic.Bool
	deliver := func(actx context.Context) {
		s, err := c.dialSessionOnce(actx)
		if err == nil && !claimed.CompareAndSwap(false, true) {
			_ = s.Close()
			return
		}
		out <- dialOutcome{sess: s, err: err}
	}

	ctx1, cancel1 := context.WithCancel(ctx)
	go deliver(ctx1)

	timer := time.NewTimer(warpHappyEyeballsDelay)
	select {
	case r := <-out:
		timer.Stop()
		cancel1()
		return r.sess, r.err
	case <-ctx.Done():
		timer.Stop()
		cancel1()
		if !claimed.CompareAndSwap(false, true) {
			if r := <-out; r.sess != nil {
				_ = r.sess.Close()
			}
		}
		return nil, ctx.Err()
	case <-timer.C:
	}

	ctx2, cancel2 := context.WithCancel(ctx)
	go deliver(ctx2)

	pending := 2
	var firstErr error
	for pending > 0 {
		select {
		case r := <-out:
			pending--
			if r.err == nil {
				cancel1()
				cancel2()
				return r.sess, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		case <-ctx.Done():
			cancel1()
			cancel2()
			if !claimed.CompareAndSwap(false, true) {
				for {
					r := <-out
					if r.sess != nil {
						_ = r.sess.Close()
						break
					}
				}
			}
			return nil, ctx.Err()
		}
	}
	cancel1()
	cancel2()
	return nil, firstErr
}

func (c *Client) dialSessionOnce(ctx context.Context) (*Session, error) {
	var raw net.Conn
	var err error
	var ciphers *sessionCiphers

	if c.cfg.RealityDialer != nil {
		raw, err = c.cfg.RealityDialer(ctx)
		if err != nil {
			return nil, err
		}
		dl := time.Now().Add(c.cfg.ConnectTimeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = raw.SetDeadline(dl)
		stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
		err = clientRealityPreface(raw, c.tokHash)
		stopCancel()
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = raw.SetDeadline(time.Time{})
	} else {
		host := c.cfg.ServerIP
		if host == "" {
			host = c.cfg.TargetHost
		}
		addr := net.JoinHostPort(host, strconv.Itoa(c.cfg.Port))
		if c.cfg.DialContext != nil {
			raw, err = c.cfg.DialContext(ctx, "tcp", addr)
		} else {
			nd := &net.Dialer{
				Timeout:   c.cfg.ConnectTimeout,
				KeepAlive: 30 * time.Second,
				LocalAddr: c.cfg.LocalAddr,
				Control:   c.cfg.Control,
			}
			raw, err = nd.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			return nil, err
		}
		if tcp, ok := raw.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(30 * time.Second)
		}

		dl := time.Now().Add(c.cfg.ConnectTimeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = raw.SetDeadline(dl)
		stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
		ciphers, err = clientHandshake(raw, c.srvPub, c.tokHash)
		stopCancel()
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = raw.SetDeadline(time.Time{})
	}

	c.dials.Add(1)
	var sess *Session
	sess = newSession(raw, ciphers, true, nil, nil, func() {
		c.mu.Lock()
		for i, cur := range c.stripes {
			if cur == sess {
				c.stripes = append(c.stripes[:i], c.stripes[i+1:]...)
				break
			}
		}
		c.mu.Unlock()
	})
	return sess, nil
}

func (c *Client) healthLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.closedCh:
			return
		case <-ticker.C:
			c.mu.Lock()
			snapshot := append([]*Session(nil), c.stripes...)
			c.mu.Unlock()
			now := time.Now().UnixNano()
			for _, s := range snapshot {
				if s.IsClosed() {
					continue
				}
				if time.Duration(now-s.lastRecvNs.Load()) >= readIdleInterval {
					go func(sess *Session) {
						pctx, cancel := context.WithTimeout(context.Background(), pingWaitTimeout)
						defer cancel()
						if _, err := sess.Ping(pctx); err != nil {
							_ = sess.Close()
						}
					}(s)
				}
			}
		}
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.epoch++
	if c.inflight != nil {
		c.inflight.cancel()
		c.inflight = nil
	}
	c.runCancel()
	close(c.closedCh)
	list := c.stripes
	c.stripes = nil
	c.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
	return nil
}
