package server

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// copyDirectTCP copies raw TCP bytes directly between dst and src. When no
// per-stream bandwidth limiter or managed permit is active and both endpoints
// are *net.TCPConn, it streams 4 MiB chunks through (*net.TCPConn).ReadFrom so
// Linux executes kernel-space splice(2) with zero user-space copies.
func unwrapTCP(c net.Conn) net.Conn {
	type unwrapper interface{ Unwrap() net.Conn }
	for c != nil {
		u, ok := c.(unwrapper)
		if !ok {
			return c
		}
		next := u.Unwrap()
		if next == nil || next == c {
			return c
		}
		c = next
	}
	return c
}

func isNetTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func copyDirectTCP(dst, src net.Conn, idle time.Duration, counter, total *atomic.Int64, limit *Limiter, p Permit, upload bool, ctx context.Context, lastActive *atomic.Int64) error {
	dst = unwrapTCP(dst)
	src = unwrapTCP(src)
	if limit == nil && p == nil {
		dstTCP, okDst := dst.(*net.TCPConn)
		srcTCP, okSrc := src.(*net.TCPConn)
		if okDst && okSrc {
			const spliceChunk = 4 << 20
			var lastDeadline time.Time
			for {
				if idle > 0 {
					now := time.Now()
					if now.Sub(lastDeadline) >= 5*time.Second {
						lastDeadline = now
						dl := now.Add(idle)
						_ = srcTCP.SetReadDeadline(dl)
						_ = dstTCP.SetWriteDeadline(dl)
					}
				}
				n, err := dstTCP.ReadFrom(io.LimitReader(srcTCP, spliceChunk))
				if n > 0 {
					if lastActive != nil {
						lastActive.Store(time.Now().UnixNano())
					}
					counter.Add(n)
					if total != nil {
						total.Add(n)
					}
				}
				if err != nil {
					if idle > 0 && lastActive != nil && ctx.Err() == nil && isNetTimeout(err) {
						if rem := idle - time.Since(time.Unix(0, lastActive.Load())); rem > 0 {
							lastDeadline = time.Now()
							_ = srcTCP.SetReadDeadline(lastDeadline.Add(rem))
							_ = dstTCP.SetWriteDeadline(lastDeadline.Add(idle))
							continue
						}
					}
					return err
				}
				if n == 0 {
					return nil
				}
			}
		}
	}
	icSrc := newIdleConn(src, idle, lastActive)
	icDst := newIdleConn(dst, idle, lastActive)
	var reader io.Reader = icSrc
	if limit != nil {
		reader = throttledReader{r: reader, l: limit, ctx: ctx}
	}
	if p != nil {
		reader = accountReader{reader: reader, access: p, upload: upload}
	}
	reader = countReader{r: reader, n: counter, total: total}
	buf := getRelayBuf()
	_, err := io.CopyBuffer(icDst, reader, *buf)
	putRelayBuf(buf)
	return err
}
