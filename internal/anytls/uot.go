package anytls

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	uotMagicAddressV2 = "sp.v2.udp-over-tcp.arpa"
	uotMagicAddressV1 = "sp.udp-over-tcp.arpa"
)

// uotAddrParser 与 sing/common/uot 规范完全一致：0x00=IPv4, 0x01=IPv6, 0x02=FQDN。
var uotAddrParser = M.NewSerializer(
	M.AddressFamilyByte(0x00, M.AddressFamilyIPv4),
	M.AddressFamilyByte(0x01, M.AddressFamilyIPv6),
	M.AddressFamilyByte(0x02, M.AddressFamilyFqdn),
)

// UnconnectedUDPDialer 为可选扩展接口：允许服务端为 AnyTLS UoT 非连接模式创建支持 Full-Cone 多目标收发的未连接 UDP Socket。
type UnconnectedUDPDialer interface {
	ListenTargetUDP() (*net.UDPConn, error)
}

func isUoTDestination(dest M.Socksaddr) (isUoT bool, isV2 bool) {
	if !dest.IsFqdn() {
		return false, false
	}
	fqdn := strings.ToLower(strings.TrimSuffix(dest.Fqdn, "."))
	switch fqdn {
	case uotMagicAddressV2:
		return true, true
	case uotMagicAddressV1:
		return true, false
	default:
		return false, false
	}
}

func (h *anyHandler) serveUoT(ctx context.Context, conn net.Conn, isV2 bool) {
	// 立即回复 AnyTLS v2 cmdSYNACK，避免 Mihomo / sing-box 等延迟写 UoT 请求头（LazyConn）的客户端触发 3 秒握手超时。
	if r, ok := conn.(handshakeReporter); ok {
		if err := r.HandshakeSuccess(); err != nil {
			return
		}
	}

	idle := h.s.cfg.IdleTimeout
	var isConnect bool
	var reqDest M.Socksaddr
	if isV2 {
		if rd, ok := conn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = rd.SetReadDeadline(time.Now().Add(min(idle, 15*time.Second)))
		}
		var flag [1]byte
		if _, err := io.ReadFull(conn, flag[:]); err != nil {
			return
		}
		isConnect = flag[0] != 0
		var err error
		reqDest, err = M.SocksaddrSerializer.ReadAddrPort(conn)
		if err != nil {
			return
		}
		if rd, ok := conn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = rd.SetReadDeadline(time.Time{})
		}
	}

	if h.s.cfg.ActiveCounter != nil {
		h.s.cfg.ActiveCounter.Add(1)
		defer h.s.cfg.ActiveCounter.Add(-1)
	}

	if isV2 && isConnect {
		h.serveUoTConnected(ctx, conn, reqDest)
		return
	}
	h.serveUoTUnconnected(ctx, conn)
}

func (h *anyHandler) serveUoTConnected(ctx context.Context, conn net.Conn, dest M.Socksaddr) {
	host := dest.AddrString()
	port := int(dest.Port)
	if host == "" || port < 1 || port > 65535 {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	dialCtx, cancel := context.WithTimeout(ctx, h.s.cfg.DialTimeout)
	ips, status := h.s.cfg.Dialer.ResolveTarget(dialCtx, host, target)
	cancel()
	if status != 0 || len(ips) == 0 {
		return
	}
	uc, err := h.s.cfg.Dialer.DialTargetUDP(ips[0], port)
	if err != nil {
		return
	}
	defer uc.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = uc.Close()
		_ = conn.Close()
	})
	defer stop()

	idle := h.s.cfg.IdleTimeout
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		pktBuf := make([]byte, 65535)
		for {
			_ = uc.SetReadDeadline(time.Now().Add(idle))
			n, rerr := uc.Read(pktBuf)
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
				_ = conn.Close()
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if h.s.cfg.DownLimiter != nil {
				if err := h.s.cfg.DownLimiter.Wait(ctx, n); err != nil {
					_ = conn.Close()
					return
				}
			}
			frame := make([]byte, 2+n)
			binary.BigEndian.PutUint16(frame[0:2], uint16(n))
			copy(frame[2:], pktBuf[:n])
			_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			_, werr := conn.Write(frame)
			_ = conn.SetWriteDeadline(time.Time{})
			if werr != nil {
				return
			}
			if h.s.cfg.Downloaded != nil {
				h.s.cfg.Downloaded.Add(int64(n))
			}
		}
	}()

	rd, hasRD := conn.(interface{ SetReadDeadline(time.Time) error })
	var lenBuf [2]byte
	pktBuf := make([]byte, 65535)
	for {
		if hasRD && idle > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(idle))
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
				continue
			}
			break
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen == 0 {
			continue
		}
		if _, err := io.ReadFull(conn, pktBuf[:plen]); err != nil {
			break
		}
		lastActive.Store(time.Now().UnixNano())
		if h.s.cfg.UpLimiter != nil {
			if err := h.s.cfg.UpLimiter.Wait(ctx, plen); err != nil {
				break
			}
		}
		_ = uc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := uc.Write(pktBuf[:plen]); err != nil {
			break
		}
		if h.s.cfg.Uploaded != nil {
			h.s.cfg.Uploaded.Add(int64(plen))
		}
	}
	_ = uc.Close()
	<-downDone
}

func (h *anyHandler) serveUoTUnconnected(ctx context.Context, conn net.Conn) {
	var uc *net.UDPConn
	var err error
	if ud, ok := h.s.cfg.Dialer.(UnconnectedUDPDialer); ok {
		uc, err = ud.ListenTargetUDP()
	} else {
		uc, err = net.ListenUDP("udp4", nil)
	}
	if err != nil {
		return
	}
	defer uc.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = uc.Close()
		_ = conn.Close()
	})
	defer stop()

	idle := h.s.cfg.IdleTimeout
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		pktBuf := make([]byte, 65535)
		for {
			_ = uc.SetReadDeadline(time.Now().Add(idle))
			n, raddr, rerr := uc.ReadFromUDP(pktBuf)
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
					continue
				}
				_ = conn.Close()
				return
			}
			if n > 65535 {
				continue
			}
			lastActive.Store(time.Now().UnixNano())
			if h.s.cfg.DownLimiter != nil {
				if err := h.s.cfg.DownLimiter.Wait(ctx, n); err != nil {
					_ = conn.Close()
					return
				}
			}
			var src M.Socksaddr
			if raddr != nil {
				if addr, ok := netip.AddrFromSlice(raddr.IP); ok {
					src = M.SocksaddrFrom(addr.Unmap(), uint16(raddr.Port))
				}
			}
			out := buf.NewSize(uotAddrParser.AddrPortLen(src) + 2 + n)
			if werr := uotAddrParser.WriteAddrPort(out, src); werr != nil {
				out.Release()
				continue
			}
			binary.BigEndian.PutUint16(out.Extend(2), uint16(n))
			_, _ = out.Write(pktBuf[:n])
			_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			_, werr := conn.Write(out.Bytes())
			_ = conn.SetWriteDeadline(time.Time{})
			out.Release()
			if werr != nil {
				return
			}
			if h.s.cfg.Downloaded != nil {
				h.s.cfg.Downloaded.Add(int64(n))
			}
		}
	}()

	cache := make(map[string]*net.UDPAddr, 8)
	resolveDst := func(dest M.Socksaddr) (*net.UDPAddr, bool) {
		host := dest.AddrString()
		port := int(dest.Port)
		if host == "" || port < 1 || port > 65535 {
			return nil, false
		}
		key := net.JoinHostPort(host, strconv.Itoa(port))
		if cached, ok := cache[key]; ok {
			return cached, true
		}
		resolveTimeout := min(h.s.cfg.DialTimeout, 5*time.Second)
		dialCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
		ips, status := h.s.cfg.Dialer.ResolveTarget(dialCtx, host, key)
		cancel()
		if status != 0 || len(ips) == 0 {
			return nil, false
		}
		ua := &net.UDPAddr{IP: ips[0], Port: port}
		if len(cache) >= 64 {
			clear(cache)
		}
		cache[key] = ua
		return ua, true
	}

	rd, hasRD := conn.(interface{ SetReadDeadline(time.Time) error })
	var lenBuf [2]byte
	pktBuf := make([]byte, 65535)
	for {
		if hasRD && idle > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(idle))
		}
		pktDest, err := uotAddrParser.ReadAddrPort(conn)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idle {
				continue
			}
			break
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			break
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen > 0 {
			if _, err := io.ReadFull(conn, pktBuf[:plen]); err != nil {
				break
			}
		}
		lastActive.Store(time.Now().UnixNano())
		if plen == 0 {
			continue
		}
		dstAddr, ok := resolveDst(pktDest)
		if !ok {
			continue
		}
		if h.s.cfg.UpLimiter != nil {
			if err := h.s.cfg.UpLimiter.Wait(ctx, plen); err != nil {
				break
			}
		}
		_ = uc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := uc.WriteToUDP(pktBuf[:plen], dstAddr); err == nil && h.s.cfg.Uploaded != nil {
			h.s.cfg.Uploaded.Add(int64(plen))
		}
	}
	_ = uc.Close()
	<-downDone
}

type udpRecvItem struct {
	data []byte
	err  error
}

// UDPStream 实现基于标准 sing-box UoT v2（sp.v2.udp-over-tcp.arpa, isConnect=true）的 AnyTLS UDP 数据报通道。
type UDPStream struct {
	conn      net.Conn
	writeMu   sync.Mutex
	recvCh    chan udpRecvItem
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

// OpenUDP 通过 AnyTLS 连接池打开基于标准 UoT v2 的 UDP 转发通道。
func (c *Client) OpenUDP(ctx context.Context, target string) (*UDPStream, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, errors.New("anytls: invalid udp target")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, errors.New("anytls: invalid udp target port")
	}
	ac, err := c.ensureClient()
	if err != nil {
		return nil, err
	}
	rawConn, err := ac.CreateProxy(ctx, M.Socksaddr{Fqdn: uotMagicAddressV2})
	if err != nil {
		return nil, err
	}
	conn := &eofConn{Conn: rawConn}

	dest := M.ParseSocksaddrHostPort(host, uint16(portNum))
	hdr := buf.NewSize(1 + M.SocksaddrSerializer.AddrPortLen(dest))
	_ = hdr.WriteByte(1) // isConnect = true
	if err := M.SocksaddrSerializer.WriteAddrPort(hdr, dest); err != nil {
		hdr.Release()
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = conn.Write(hdr.Bytes())
	hdr.Release()
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	u := &UDPStream{
		conn:   conn,
		recvCh: make(chan udpRecvItem, 64),
		done:   make(chan struct{}),
	}
	go u.recvLoop()
	return u, nil
}

func (u *UDPStream) recvLoop() {
	defer func() {
		u.closed.Store(true)
		u.closeDone()
	}()
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(u.conn, lenBuf[:]); err != nil {
			select {
			case u.recvCh <- udpRecvItem{err: err}:
			case <-u.done:
			}
			return
		}
		plen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if plen == 0 {
			continue
		}
		pkt := make([]byte, plen)
		if _, err := io.ReadFull(u.conn, pkt); err != nil {
			select {
			case u.recvCh <- udpRecvItem{err: err}:
			case <-u.done:
			}
			return
		}
		select {
		case u.recvCh <- udpRecvItem{data: pkt}:
		case <-u.done:
			return
		default:
		}
	}
}

func (u *UDPStream) closeDone() {
	u.closeOnce.Do(func() {
		close(u.done)
	})
}

func (u *UDPStream) Send(b []byte) error {
	if len(b) > 65535 {
		return errors.New("anytls: udp datagram too large")
	}
	if u.closed.Load() {
		return net.ErrClosed
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(b)))
	copy(frame[2:], b)
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.closed.Load() {
		return net.ErrClosed
	}
	_ = u.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := u.conn.Write(frame)
	_ = u.conn.SetWriteDeadline(time.Time{})
	return err
}

func (u *UDPStream) Receive(ctx context.Context) ([]byte, error) {
	select {
	case item := <-u.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	default:
	}
	select {
	case item := <-u.recvCh:
		if item.err != nil {
			return nil, item.err
		}
		return item.data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-u.done:
		select {
		case item := <-u.recvCh:
			if item.err != nil {
				return nil, item.err
			}
			return item.data, nil
		default:
			return nil, io.EOF
		}
	}
}

func (u *UDPStream) Close() error {
	u.closed.Store(true)
	u.closeDone()
	return u.conn.Close()
}
