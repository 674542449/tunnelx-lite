package warp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	initialStreamWindow = 4 << 20 // 4 MiB 单流独立接收窗口（支持高延迟大带宽同时限制慢读端内存）
	windowRefreshStep   = 1 << 20 // 每消费 1 MiB 自动回补窗口
	maxBufferedPerUDP   = 256
)

var (
	writeBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 68<<10); return &b }}
	frameBufPool = sync.Pool{New: func() any { b := make([]byte, 0, 65280); return &b }}
)

// Session 表示一条已通过双向认证的 TXWarp 加密多路承载连接（支持 TCP 流与 UDP 数据报通道）。
type Session struct {
	conn     net.Conn
	isClient bool

	writeMu sync.Mutex
	wCip    *recordCipher
	rCip    *recordCipher

	mu          sync.Mutex
	streams     map[uint32]*Stream
	udpStreams  map[uint32]*UDPStream
	pings       map[uint64]chan struct{}
	nextSID     uint32
	draining    atomic.Bool
	closed      atomic.Bool
	closedCh    chan struct{}
	closeReason error

	lastRecvNs atomic.Int64
	lastRttNs  atomic.Int64

	onTCPStream func(*Stream, bool)
	onUDPStream func(*UDPStream)
	onClosed    func()
}

func newSession(conn net.Conn, ciphers *sessionCiphers, isClient bool, onTCP func(*Stream, bool), onUDP func(*UDPStream), onClosed func()) *Session {
	var wCip, rCip *recordCipher
	if ciphers != nil {
		wCip = ciphers.write
		rCip = ciphers.read
	}
	s := &Session{
		conn:        conn,
		isClient:    isClient,
		wCip:        wCip,
		rCip:        rCip,
		streams:     make(map[uint32]*Stream),
		udpStreams:  make(map[uint32]*UDPStream),
		pings:       make(map[uint64]chan struct{}),
		nextSID:     1,
		closedCh:    make(chan struct{}),
		onTCPStream: onTCP,
		onUDPStream: onUDP,
		onClosed:    onClosed,
	}
	s.lastRecvNs.Store(time.Now().UnixNano())
	go s.readLoop()
	return s
}

func (s *Session) IsClosed() bool   { return s.closed.Load() }
func (s *Session) IsDraining() bool { return s.draining.Load() || s.closed.Load() }

func (s *Session) ActiveStreams() int {
	s.mu.Lock()
	n := len(s.streams) + len(s.udpStreams)
	s.mu.Unlock()
	return n
}

func (s *Session) LastRTT() time.Duration {
	return time.Duration(s.lastRttNs.Load())
}

func (s *Session) MarkDraining() {
	if s.draining.CompareAndSwap(false, true) {
		_ = s.sendRawFrame(appendGoAwayFrame(nil), true)
		if s.ActiveStreams() == 0 {
			_ = s.Close()
		}
	}
}

func (s *Session) Close() error {
	s.fail(net.ErrClosed)
	return nil
}

func (s *Session) fail(err error) {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	s.draining.Store(true)
	_ = s.conn.Close()

	s.mu.Lock()
	if s.closeReason == nil {
		s.closeReason = err
	}
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*Stream)

	udps := make([]*UDPStream, 0, len(s.udpStreams))
	for _, us := range s.udpStreams {
		udps = append(udps, us)
	}
	s.udpStreams = make(map[uint32]*UDPStream)

	pings := s.pings
	s.pings = make(map[uint64]chan struct{})
	s.mu.Unlock()

	close(s.closedCh)
	for _, ch := range pings {
		close(ch)
	}
	for _, st := range streams {
		st.abortFromSession(err)
	}
	for _, us := range udps {
		us.closeFromSession()
	}
	if s.onClosed != nil {
		s.onClosed()
	}
}

func (s *Session) sendRawFrame(plainFrame []byte, padSmall bool) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	wb := writeBufPool.Get().(*[]byte)
	buf := (*wb)[:0]
	var err error
	if s.wCip != nil {
		buf, err = s.wCip.sealRecord(buf, plainFrame, padSmall)
	} else {
		if len(plainFrame) == 0 || len(plainFrame) > maxPlainFrameSize {
			err = errors.New("TXWarp plain frame exceeds max record size")
		} else {
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(plainFrame)))
			buf = append(buf, plainFrame...)
		}
	}
	if err == nil {
		_ = s.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, err = s.conn.Write(buf)
		_ = s.conn.SetWriteDeadline(time.Time{})
	}
	*wb = buf[:0]
	writeBufPool.Put(wb)
	if err != nil {
		s.fail(err)
	}
	return err
}

// Ping 发送加密心跳帧并精确测量往返时延（RTT）。
func (s *Session) Ping(ctx context.Context) (time.Duration, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	id := mathrand.Uint64()
	if id == 0 {
		id = 1
	}
	ch := make(chan struct{})
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	s.pings[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pings, id)
		s.mu.Unlock()
	}()

	start := time.Now()
	if err := s.sendRawFrame(appendPingFrame(nil, framePing, id), true); err != nil {
		return 0, err
	}
	select {
	case <-ch:
		if s.closed.Load() {
			return 0, net.ErrClosed
		}
		rtt := time.Since(start)
		if rtt <= 0 {
			rtt = time.Microsecond
		}
		s.lastRttNs.Store(int64(rtt))
		return rtt, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.closedCh:
		return 0, net.ErrClosed
	}
}

func (s *Session) OpenStream(ctx context.Context, target string, waitAck bool) (*Stream, error) {
	if s.IsDraining() {
		return nil, net.ErrClosed
	}
	s.mu.Lock()
	if s.IsDraining() {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	sid := s.nextSID
	s.nextSID += 2
	st := newStream(s, sid, target, true, !waitAck)
	s.streams[sid] = st
	s.mu.Unlock()

	if !waitAck {
		// 0-RTT 快速流打开：延迟至首次 Write 或 12ms 定时器自动发出 FrameOpenTCP（与首包数据合并为单条加密记录）
		st.armFastOpenTimer()
		return st, nil
	}

	fb := frameBufPool.Get().(*[]byte)
	f := appendOpenTCPFrame((*fb)[:0], sid, true, target, nil)
	err := s.sendRawFrame(f, true)
	*fb = f[:0]
	frameBufPool.Put(fb)
	if err != nil {
		s.removeStream(sid)
		return nil, err
	}

	select {
	case status := <-st.openAckCh:
		if status != OpenStatusOK {
			s.removeStream(sid)
			return nil, &OpenStreamError{Status: status}
		}
		return st, nil
	case <-ctx.Done():
		_ = st.Close()
		return nil, ctx.Err()
	case <-s.closedCh:
		return nil, net.ErrClosed
	}
}

func (s *Session) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	if s.IsDraining() {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.IsDraining() {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	sid := s.nextSID
	s.nextSID += 2
	us := newUDPStream(s, sid, target)
	s.udpStreams[sid] = us
	s.mu.Unlock()

	fb := frameBufPool.Get().(*[]byte)
	f := appendOpenUDPFrame((*fb)[:0], sid, target)
	err := s.sendRawFrame(f, true)
	*fb = f[:0]
	frameBufPool.Put(fb)
	if err != nil {
		s.removeUDPStream(sid)
		return nil, err
	}
	return us, nil
}

func (s *Session) removeStream(sid uint32) {
	s.mu.Lock()
	delete(s.streams, sid)
	empty := len(s.streams) == 0 && len(s.udpStreams) == 0 && s.draining.Load()
	s.mu.Unlock()
	if empty {
		_ = s.Close()
	}
}

func (s *Session) removeUDPStream(sid uint32) {
	s.mu.Lock()
	delete(s.udpStreams, sid)
	empty := len(s.streams) == 0 && len(s.udpStreams) == 0 && s.draining.Load()
	s.mu.Unlock()
	if empty {
		_ = s.Close()
	}
}

func (s *Session) readLoop() {
	var cipherScratch, plainScratch []byte
	for {
		var plain []byte
		var err error
		if s.rCip != nil {
			plain, err = s.rCip.readRecord(s.conn, &cipherScratch, &plainScratch)
		} else {
			var hdr [2]byte
			if _, err = io.ReadFull(s.conn, hdr[:]); err == nil {
				n := int(binary.BigEndian.Uint16(hdr[:]))
				if n == 0 || n > maxPlainFrameSize {
					err = errRecordCorrupt
				} else {
					if cap(plainScratch) < n {
						plainScratch = make([]byte, n)
					}
					pbuf := plainScratch[:n]
					if _, err = io.ReadFull(s.conn, pbuf); err == nil {
						plain = pbuf
					}
				}
			}
		}
		if err != nil {
			s.fail(err)
			return
		}
		s.lastRecvNs.Store(time.Now().UnixNano())
		if err := walkFrames(plain, s.dispatchFrame); err != nil {
			s.fail(err)
			return
		}
	}
}

func (s *Session) dispatchFrame(f parsedFrame) error {
	switch f.typ {
	case frameOpenTCP:
		if s.isClient || s.onTCPStream == nil {
			return errors.New("unexpected frameOpenTCP")
		}
		st := newStream(s, f.streamID, f.target, false, false)
		if len(f.data) > 0 {
			st.deliver(f.data, false)
		}
		s.mu.Lock()
		if _, dup := s.streams[f.streamID]; dup {
			s.mu.Unlock()
			return nil
		}
		s.streams[f.streamID] = st
		s.mu.Unlock()
		waitAck := f.flags&openFlagWaitAck != 0
		go s.onTCPStream(st, waitAck)

	case frameOpenAck:
		s.mu.Lock()
		st := s.streams[f.streamID]
		s.mu.Unlock()
		if st != nil {
			st.notifyOpenAck(f.status)
		}

	case frameData:
		s.mu.Lock()
		st := s.streams[f.streamID]
		s.mu.Unlock()
		if st != nil {
			st.deliver(f.data, f.flags&dataFlagFIN != 0)
		}

	case frameWindow:
		s.mu.Lock()
		st := s.streams[f.streamID]
		s.mu.Unlock()
		if st != nil && f.window > 0 {
			st.addSendWindow(int64(f.window))
		}

	case frameReset:
		s.mu.Lock()
		st := s.streams[f.streamID]
		us := s.udpStreams[f.streamID]
		delete(s.streams, f.streamID)
		delete(s.udpStreams, f.streamID)
		s.mu.Unlock()
		if st != nil {
			st.abortFromPeer()
		}
		if us != nil {
			us.closeFromSession()
		}

	case frameOpenUDP:
		if s.isClient || s.onUDPStream == nil {
			return errors.New("unexpected frameOpenUDP")
		}
		us := newUDPStream(s, f.streamID, f.target)
		s.mu.Lock()
		if _, dup := s.udpStreams[f.streamID]; dup {
			s.mu.Unlock()
			return nil
		}
		s.udpStreams[f.streamID] = us
		s.mu.Unlock()
		go s.onUDPStream(us)

	case frameUDP:
		s.mu.Lock()
		us := s.udpStreams[f.streamID]
		s.mu.Unlock()
		if us != nil {
			us.deliver(f.data)
		}

	case framePing:
		pid := f.pingID
		go func() {
			_ = s.sendRawFrame(appendPingFrame(nil, framePong, pid), true)
		}()

	case framePong:
		s.mu.Lock()
		ch, ok := s.pings[f.pingID]
		if ok {
			delete(s.pings, f.pingID)
		}
		s.mu.Unlock()
		if ok {
			close(ch)
		}

	case frameGoAway:
		s.draining.Store(true)
	}
	return nil
}

// Stream 实现单流独立窗口背压与零额外 RTT 首包合并的全双工字节流。
type Stream struct {
	sess   *Session
	id     uint32
	target string

	openAckOnce sync.Once
	openAckCh   chan byte

	rmu          sync.Mutex
	recvBuf      []byte
	recvConsumed uint32
	recvEOF      bool
	recvErr      error
	readDeadline time.Time
	readTimer    *time.Timer
	readWake     chan struct{}

	wmu           sync.Mutex
	openSendMu    sync.Mutex
	openSent      atomic.Bool
	needFastOpen  bool
	fastOpenTimer *time.Timer
	sendWin       int64
	finSent       bool
	writeClosed   bool
	writeErr      error
	writeDeadline time.Time
	writeTimer    *time.Timer
	writeWake     chan struct{}

	closedOnce sync.Once
}

func newStream(sess *Session, id uint32, target string, isClient bool, needFastOpen bool) *Stream {
	_ = isClient
	st := &Stream{
		sess:         sess,
		id:           id,
		target:       target,
		openAckCh:    make(chan byte, 1),
		readWake:     make(chan struct{}, 1),
		needFastOpen: needFastOpen,
		sendWin:      initialStreamWindow,
		writeWake:    make(chan struct{}, 1),
	}
	st.openSent.Store(!needFastOpen)
	return st
}

func (st *Stream) Target() string { return st.target }
func (st *Stream) ID() uint32     { return st.id }

func (st *Stream) armFastOpenTimer() {
	st.wmu.Lock()
	if st.needFastOpen {
		st.fastOpenTimer = time.AfterFunc(12*time.Millisecond, func() {
			st.openSendMu.Lock()
			defer st.openSendMu.Unlock()
			st.wmu.Lock()
			if !st.needFastOpen || st.writeClosed {
				st.wmu.Unlock()
				return
			}
			st.needFastOpen = false
			st.wmu.Unlock()
			fb := frameBufPool.Get().(*[]byte)
			f := appendOpenTCPFrame((*fb)[:0], st.id, false, st.target, nil)
			_ = st.sess.sendRawFrame(f, true)
			st.openSent.Store(true)
			*fb = f[:0]
			frameBufPool.Put(fb)
		})
	}
	st.wmu.Unlock()
}

func (st *Stream) notifyOpenAck(status byte) {
	st.openAckOnce.Do(func() {
		if status != OpenStatusOK {
			st.rmu.Lock()
			if st.recvErr == nil && !st.recvEOF {
				st.recvErr = &OpenStreamError{Status: status}
			}
			st.rmu.Unlock()
			signalWake(st.readWake)
		}
		st.openAckCh <- status
	})
}

func (st *Stream) SendOpenAck(status byte) error {
	return st.sess.sendRawFrame(appendOpenAckFrame(nil, st.id, status), true)
}

func (st *Stream) deliver(data []byte, fin bool) {
	st.rmu.Lock()
	if st.recvErr != nil || st.recvEOF {
		st.rmu.Unlock()
		return
	}
	if len(data) > 0 {
		if len(st.recvBuf)+len(data) > initialStreamWindow*2 {
			st.recvErr = errors.New("stream receive window exceeded")
			st.rmu.Unlock()
			signalWake(st.readWake)
			go func() { _ = st.Close() }()
			return
		}
		st.recvBuf = append(st.recvBuf, data...)
	}
	if fin {
		st.recvEOF = true
	}
	st.rmu.Unlock()
	signalWake(st.readWake)
}

func (st *Stream) addSendWindow(delta int64) {
	st.wmu.Lock()
	st.sendWin += delta
	st.wmu.Unlock()
	signalWake(st.writeWake)
}

func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		st.rmu.Lock()
		if len(st.recvBuf) > 0 {
			n := copy(p, st.recvBuf)
			if n == len(st.recvBuf) {
				st.recvBuf = st.recvBuf[:0]
			} else {
				copy(st.recvBuf, st.recvBuf[n:])
				st.recvBuf = st.recvBuf[:len(st.recvBuf)-n]
			}
			st.recvConsumed += uint32(n)
			var credit uint32
			if !st.recvEOF && st.recvErr == nil && st.recvConsumed >= windowRefreshStep {
				credit = st.recvConsumed
				st.recvConsumed = 0
			}
			st.rmu.Unlock()
			if credit > 0 {
				_ = st.sess.sendRawFrame(appendWindowFrame(nil, st.id, credit), false)
			}
			return n, nil
		}
		if st.recvErr != nil {
			err := st.recvErr
			st.rmu.Unlock()
			return 0, err
		}
		if st.recvEOF {
			st.rmu.Unlock()
			return 0, io.EOF
		}
		dl := st.readDeadline
		st.rmu.Unlock()

		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		var timerCh <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			timer = time.NewTimer(time.Until(dl))
			timerCh = timer.C
		}
		select {
		case <-st.readWake:
		case <-timerCh:
		case <-st.sess.closedCh:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (st *Stream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		needOpenLock := !st.openSent.Load()
		if needOpenLock {
			st.openSendMu.Lock()
		}
		st.wmu.Lock()
		if st.writeErr != nil {
			err := st.writeErr
			st.wmu.Unlock()
			if needOpenLock {
				st.openSendMu.Unlock()
			}
			return total, err
		}
		if st.writeClosed {
			st.wmu.Unlock()
			if needOpenLock {
				st.openSendMu.Unlock()
			}
			return total, io.ErrClosedPipe
		}
		if st.sendWin <= 0 {
			dl := st.writeDeadline
			st.wmu.Unlock()
			if needOpenLock {
				st.openSendMu.Unlock()
			}
			if !dl.IsZero() && !time.Now().Before(dl) {
				return total, os.ErrDeadlineExceeded
			}
			var timerCh <-chan time.Time
			var timer *time.Timer
			if !dl.IsZero() {
				timer = time.NewTimer(time.Until(dl))
				timerCh = timer.C
			}
			select {
			case <-st.writeWake:
			case <-timerCh:
			case <-st.sess.closedCh:
			}
			if timer != nil {
				timer.Stop()
			}
			continue
		}

		chunk := len(p)
		if chunk > maxDataChunkLen {
			chunk = maxDataChunkLen
		}
		if int64(chunk) > st.sendWin {
			chunk = int(st.sendWin)
		}
		st.sendWin -= int64(chunk)
		firstOpen := st.needFastOpen
		if firstOpen {
			st.needFastOpen = false
			if st.fastOpenTimer != nil {
				st.fastOpenTimer.Stop()
			}
		}
		st.wmu.Unlock()

		fb := frameBufPool.Get().(*[]byte)
		var f []byte
		if firstOpen {
			f = appendOpenTCPFrame((*fb)[:0], st.id, false, st.target, p[:chunk])
		} else {
			f = appendDataFrame((*fb)[:0], st.id, false, p[:chunk])
		}
		err := st.sess.sendRawFrame(f, firstOpen)
		if firstOpen {
			st.openSent.Store(true)
		}
		if needOpenLock {
			st.openSendMu.Unlock()
		}
		*fb = f[:0]
		frameBufPool.Put(fb)
		if err != nil {
			return total, err
		}
		total += chunk
		p = p[chunk:]
	}
	return total, nil
}

func (st *Stream) CloseWrite() error {
	needOpenLock := !st.openSent.Load()
	if needOpenLock {
		st.openSendMu.Lock()
	}
	st.wmu.Lock()
	if st.writeClosed {
		st.wmu.Unlock()
		if needOpenLock {
			st.openSendMu.Unlock()
		}
		return nil
	}
	st.writeClosed = true
	st.finSent = true
	firstOpen := st.needFastOpen
	st.needFastOpen = false
	if st.fastOpenTimer != nil {
		st.fastOpenTimer.Stop()
	}
	st.wmu.Unlock()

	if firstOpen {
		fb := frameBufPool.Get().(*[]byte)
		f := appendOpenTCPFrame((*fb)[:0], st.id, false, st.target, nil)
		f = appendDataFrame(f, st.id, true, nil)
		err := st.sess.sendRawFrame(f, true)
		st.openSent.Store(true)
		if needOpenLock {
			st.openSendMu.Unlock()
		}
		*fb = f[:0]
		frameBufPool.Put(fb)
		return err
	}
	err := st.sess.sendRawFrame(appendDataFrame(nil, st.id, true, nil), false)
	if needOpenLock {
		st.openSendMu.Unlock()
	}
	return err
}

func (st *Stream) Close() error {
	st.closedOnce.Do(func() {
		st.wmu.Lock()
		finAlreadySent := st.finSent
		wasUnopened := st.needFastOpen
		st.writeClosed = true
		st.needFastOpen = false
		if st.fastOpenTimer != nil {
			st.fastOpenTimer.Stop()
		}
		if st.writeErr == nil {
			st.writeErr = net.ErrClosed
		}
		st.wmu.Unlock()

		st.rmu.Lock()
		cleanBothEOF := finAlreadySent && st.recvEOF && st.recvErr == nil
		if st.recvErr == nil && !st.recvEOF {
			st.recvErr = net.ErrClosed
		}
		st.recvBuf = nil
		st.rmu.Unlock()

		signalWake(st.readWake)
		signalWake(st.writeWake)
		st.sess.removeStream(st.id)
		if !cleanBothEOF && !wasUnopened {
			_ = st.sess.sendRawFrame(appendResetFrame(nil, st.id), false)
		}
	})
	return nil
}

func (st *Stream) abortFromPeer() {
	st.wmu.Lock()
	st.writeClosed = true
	if st.fastOpenTimer != nil {
		st.fastOpenTimer.Stop()
	}
	if st.writeErr == nil {
		st.writeErr = io.ErrClosedPipe
	}
	st.wmu.Unlock()

	st.rmu.Lock()
	if st.recvErr == nil && !st.recvEOF {
		st.recvErr = io.ErrUnexpectedEOF
	}
	st.rmu.Unlock()

	st.notifyOpenAck(OpenStatusBadGateway)
	signalWake(st.readWake)
	signalWake(st.writeWake)
}

func (st *Stream) abortFromSession(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	st.wmu.Lock()
	st.writeClosed = true
	if st.fastOpenTimer != nil {
		st.fastOpenTimer.Stop()
	}
	if st.writeErr == nil {
		st.writeErr = err
	}
	st.wmu.Unlock()

	st.rmu.Lock()
	if st.recvErr == nil && !st.recvEOF {
		st.recvErr = err
	}
	st.rmu.Unlock()

	signalWake(st.readWake)
	signalWake(st.writeWake)
}

func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.rmu.Lock()
	st.readDeadline = t
	st.rmu.Unlock()
	signalWake(st.readWake)
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.wmu.Lock()
	st.writeDeadline = t
	st.wmu.Unlock()
	signalWake(st.writeWake)
	return nil
}

// UDPStream 实现 TXWarp 原生数据报通道（无分片开销，单包最高 65000 字节）。
type UDPStream struct {
	sess     *Session
	id       uint32
	target   string
	packets  chan []byte
	closed   atomic.Bool
	closedCh chan struct{}
	once     sync.Once
}

func newUDPStream(sess *Session, id uint32, target string) *UDPStream {
	return &UDPStream{
		sess:     sess,
		id:       id,
		target:   target,
		packets:  make(chan []byte, maxBufferedPerUDP),
		closedCh: make(chan struct{}),
	}
}

func (u *UDPStream) Target() string { return u.target }

func (u *UDPStream) deliver(pkt []byte) {
	if u.closed.Load() {
		return
	}
	select {
	case u.packets <- pkt:
	default:
	}
}

func (u *UDPStream) Send(b []byte) error {
	if len(b) > maxUDPPayloadLen {
		return errors.New("UDP datagram exceeds TXWarp limit")
	}
	if u.closed.Load() {
		return net.ErrClosed
	}
	fb := frameBufPool.Get().(*[]byte)
	f := appendUDPFrame((*fb)[:0], u.id, b)
	err := u.sess.sendRawFrame(f, false)
	*fb = f[:0]
	frameBufPool.Put(fb)
	return err
}

func (u *UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case b := <-u.packets:
		return b, nil
	default:
	}
	select {
	case b := <-u.packets:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-u.closedCh:
		select {
		case b := <-u.packets:
			return b, nil
		default:
			return nil, io.EOF
		}
	case <-u.sess.closedCh:
		select {
		case b := <-u.packets:
			return b, nil
		default:
			return nil, net.ErrClosed
		}
	}
}

func (u *UDPStream) Close() error {
	u.once.Do(func() {
		u.closed.Store(true)
		close(u.closedCh)
		u.sess.removeUDPStream(u.id)
		_ = u.sess.sendRawFrame(appendResetFrame(nil, u.id), false)
	})
	return nil
}

func (u *UDPStream) closeFromSession() {
	u.once.Do(func() {
		u.closed.Store(true)
		close(u.closedCh)
	})
}

func signalWake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
