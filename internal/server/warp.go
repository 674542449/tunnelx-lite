package server

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/674542449/tunnelx-lite/internal/warp"
)

// ResolveTarget 复用主服务端的 DNS 缓存、私网拦截与强制 IPv4 落地出站策略。
func (s *Server) ResolveTarget(ctx context.Context, host, target string) ([]net.IP, int) {
	return s.resolve(ctx, host, target)
}

// DialTargetTCP 复用主服务端的 Happy Eyeballs 拨号与出站 IPv4-only 规范。
func (s *Server) DialTargetTCP(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	tcpNet := "tcp"
	if s.Config.OutboundIP == "ipv4" {
		tcpNet = "tcp4"
	} else if s.Config.OutboundIP == "ipv6" {
		tcpNet = "tcp6"
	}
	return dialTarget(ctx, tcpNet, ips, port)
}

var errServerUDPDisabled = errors.New("server: UDP egress is disabled")

// DialTargetUDP 拒绝创建出站 UDP Socket（全场景禁用代理 UDP 出站）。
func (s *Server) DialTargetUDP(_ net.IP, _ int) (*net.UDPConn, error) {
	return nil, errServerUDPDisabled
}

// ListenTargetUDP 拒绝创建未连接出站 UDP Socket（全场景禁用代理 UDP 出站）。
func (s *Server) ListenTargetUDP() (*net.UDPConn, error) {
	return nil, errServerUDPDisabled
}

func (s *Server) warpConfigured() bool {
	return s.Config.WarpPrivateKey != "" && len(s.Config.Tokens) > 0
}

// NewWarpServer 构建与当前 Server 共用端口、共享流量统计、并发槽与整机限速的自研 TXWarp 服务端。
func (s *Server) NewWarpServer() (*warp.Server, error) {
	if s.Config.WarpPrivateKey == "" {
		return nil, errors.New("server: warp_private_key not configured")
	}
	if len(s.Config.Tokens) == 0 {
		return nil, errors.New("server: warp requires at least one token")
	}
	var lim warp.WaitLimiter
	if s.upLimit != nil {
		lim = s.upLimit
	} else if s.downLimit != nil {
		lim = s.downLimit
	}
	return warp.NewServer(warp.ServerConfig{
		PrivateKey:    s.Config.WarpPrivateKey,
		Tokens:        append([]string(nil), s.Config.Tokens...),
		Dialer:        s,
		DialTimeout:   time.Duration(s.Config.DialTimeout) * time.Second,
		IdleTimeout:   time.Duration(s.Config.IdleTimeout) * time.Second,
		MaxLifetime:   time.Duration(s.Config.MaxLifetime) * time.Second,
		MaxStreams:    s.Config.MaxConnections,
		ActiveCounter: &s.Active,
		Uploaded:      &s.Uploaded,
		Downloaded:    &s.Downloaded,
		Limiter:       lim,
	})
}

func isCleartextHTTPPrefix(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	p4 := string(b[:4])
	return p4 == "GET " || p4 == "POST" || p4 == "HEAD" || p4 == "PUT " ||
		p4 == "DELE" || p4 == "OPTI" || p4 == "CONN" || p4 == "PRI "
}
