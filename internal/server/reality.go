package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/674542449/tunnelx-lite/internal/vless"
)

// NewVLESSServer 构建运行在独立端口上的标准 VLESS + REALITY + Vision 服务端。
func (s *Server) NewVLESSServer() (*vless.Server, error) {
	if s.Config.RealityUUID == "" || s.Config.RealityPrivateKey == "" || s.Config.RealityDest == "" {
		return nil, errors.New("server: vless reality not configured")
	}
	var upLim, downLim vless.Limiter
	if s.upLimit != nil {
		upLim = s.upLimit
	}
	if s.downLimit != nil {
		downLim = s.downLimit
	}
	return vless.NewServer(vless.ServerConfig{
		UUID:        s.Config.RealityUUID,
		PrivateKey:  s.Config.RealityPrivateKey,
		ShortID:     s.Config.RealityShortID,
		Dest:        s.Config.RealityDest,
		ServerNames: append([]string(nil), s.Config.RealityNames...),
		DialTimeout: time.Duration(s.Config.DialTimeout) * time.Second,
		IdleTimeout: time.Duration(s.Config.IdleTimeout) * time.Second,
		MaxStreams:  s.Config.MaxConnections,
		UpLimit:     upLim,
		DownLimit:   downLim,
		Dialer:      s,
		Active:      &s.Active,
		Uploaded:    &s.Uploaded,
		Downloaded:  &s.Downloaded,
		WarpOnly:    false,
		OnWarpConn:  nil,
	})
}

// NewWarpRealityServer 为 TXWarp 独立端口构建专用的 REALITY TLS 1.3 外层服务端（WarpOnly=true，仅接受 0x57 魔数）。
func (s *Server) NewWarpRealityServer(onWarp func(ctx context.Context, rc net.Conn)) (*vless.Server, error) {
	if s.Config.RealityPrivateKey == "" || s.Config.RealityDest == "" || onWarp == nil {
		return nil, errors.New("server: txwarp reality not configured")
	}
	var upLim, downLim vless.Limiter
	if s.upLimit != nil {
		upLim = s.upLimit
	}
	if s.downLimit != nil {
		downLim = s.downLimit
	}
	return vless.NewServer(vless.ServerConfig{
		PrivateKey:  s.Config.RealityPrivateKey,
		ShortID:     s.Config.RealityShortID,
		Dest:        s.Config.RealityDest,
		ServerNames: append([]string(nil), s.Config.RealityNames...),
		DialTimeout: time.Duration(s.Config.DialTimeout) * time.Second,
		IdleTimeout: time.Duration(s.Config.IdleTimeout) * time.Second,
		MaxStreams:  s.Config.MaxConnections,
		UpLimit:     upLim,
		DownLimit:   downLim,
		Dialer:      s,
		Active:      &s.Active,
		Uploaded:    &s.Uploaded,
		Downloaded:  &s.Downloaded,
		WarpOnly:    true,
		OnWarpConn:  onWarp,
	})
}

func (s *Server) realityConfigured() bool {
	return s.Config.RealityUUID != "" && s.Config.RealityPrivateKey != "" && s.Config.RealityDest != ""
}

func (s *Server) warpRealityConfigured() bool {
	return s.Config.RealityPrivateKey != "" && s.Config.RealityDest != ""
}

// peekConn 在不消费底层流的前提下预读连接开头的字节并可完整重放给后续处理器。
type peekConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *peekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		if n == len(c.buf) {
			c.buf = nil
		} else {
			c.buf = c.buf[n:]
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *peekConn) Peek(n int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) < n {
		tmp := make([]byte, n-len(c.buf))
		m, err := c.Conn.Read(tmp)
		if m > 0 {
			c.buf = append(c.buf, tmp[:m]...)
		}
		if err != nil {
			out := make([]byte, len(c.buf))
			copy(out, c.buf)
			return out, err
		}
	}
	out := make([]byte, n)
	copy(out, c.buf[:n])
	return out, nil
}

func (c *peekConn) CloseWrite() error {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *peekConn) Unwrap() net.Conn {
	c.mu.Lock()
	empty := len(c.buf) == 0
	c.mu.Unlock()
	if empty {
		return c.Conn
	}
	return nil
}
