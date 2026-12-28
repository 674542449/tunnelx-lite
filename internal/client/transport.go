package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/anytls"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"github.com/674542449/tunnelx-lite/internal/hy2"
	"github.com/674542449/tunnelx-lite/internal/proxyclient"
	"github.com/674542449/tunnelx-lite/internal/tuic"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

type Stats struct {
	Active        atomic.Int64
	Uploaded      atomic.Int64
	Downloaded    atomic.Int64
	UDPStreams    atomic.Int64
	UDPDropped    atomic.Int64
	WarpStreams   atomic.Int64
	WarpDials     atomic.Int64
	VLESSStreams  atomic.Int64
	VLESSDials    atomic.Int64
	Hy2Streams    atomic.Int64
	Hy2Dials      atomic.Int64
	TUICStreams   atomic.Int64
	TUICDials     atomic.Int64
	AnyTLSStreams atomic.Int64
	AnyTLSDials   atomic.Int64
	SOCKS5Streams atomic.Int64
	SOCKS5Dials   atomic.Int64
	HTTPStreams   atomic.Int64
	HTTPDials     atomic.Int64
}

type Mux struct {
	Config     config.Client
	mu         sync.Mutex
	warpMu     sync.Mutex
	warp       *warp.Client
	vlessMu    sync.Mutex
	vless      *vless.Client
	hy2Mu      sync.Mutex
	hy2        *hy2.Client
	tuicMu     sync.Mutex
	tuic       *tuic.Client
	anytlsMu   sync.Mutex
	anytls     *anytls.Client
	socks5Mu   sync.Mutex
	socks5     *proxyclient.SOCKS5Client
	httpMu     sync.Mutex
	httpc      *proxyclient.HTTPClient
	upstream   atomic.Pointer[Mux]
	closed     atomic.Bool
	Stats      Stats
	recorder   atomic.Pointer[diagnostics.Logger]
	flowMu     sync.Mutex
	flows      map[string]*flowLog
	prewarmed  atomic.Bool
	bindAddr   net.Addr // 测试用：指定出站绑定地址
	uplinkIfV4 atomic.Uint32
	uplinkIfV6 atomic.Uint32
}

// SetUpstream 设置前置代理 Mux（用于链式代理：前置代理先拨号至当前节点的 Server:Port）。
func (m *Mux) SetUpstream(front *Mux) {
	m.upstream.Store(front)
}

// Upstream 返回当前节点绑定的前置代理 Mux（未设置链式时为 nil）。
func (m *Mux) Upstream() *Mux {
	return m.upstream.Load()
}

type noFlowContext struct {
	context.Context
}

func (c noFlowContext) Value(key any) any {
	if _, ok := key.(flowKey); ok {
		return nil
	}
	return c.Context.Value(key)
}

func (m *Mux) upstreamDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	front := m.Upstream()
	if front == nil {
		return nil
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		return front.DialConn(noFlowContext{ctx}, addr)
	}
}

// SetUplinkInterface 在 TUN 模式下将出站拨号绑定到物理网卡，防止回环抓包；链式场景递归下发至入口节点。
func (m *Mux) SetUplinkInterface(ifV4, ifV6 uint32) {
	if front := m.Upstream(); front != nil {
		front.SetUplinkInterface(ifV4, ifV6)
	}
	prevV4 := m.uplinkIfV4.Swap(ifV4)
	prevV6 := m.uplinkIfV6.Swap(ifV6)
	if (ifV4 != prevV4 || ifV6 != prevV6) && (ifV4 != 0 || ifV6 != 0) {
		m.ResetCarriers()
	}
}

func (m *Mux) dynamicUplinkControl() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if ctrl := uplinkControl(m.uplinkIfV4.Load(), m.uplinkIfV6.Load()); ctrl != nil {
			return ctrl(network, address, c)
		}
		return nil
	}
}

// ResetCarriers 在物理网络切换（如 Wi-Fi <-> 5G）后立即重置所有活跃底层会话，以便按新网卡重建。
func (m *Mux) ResetCarriers() {
	if front := m.Upstream(); front != nil {
		front.ResetCarriers()
	}
	m.resetWarpCarriers()
	m.resetHy2Carriers()
	m.resetTUICCarriers()
	m.resetAnyTLSCarriers()
}

func New(c config.Client) (*Mux, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	return &Mux{Config: c}, nil
}

// Mode 返回规范化的当前客户端传输协议标识。
func (m *Mux) Mode() string {
	switch {
	case m.IsWarp():
		return "txwarp"
	case m.IsVLESS():
		return "vless"
	case m.IsHy2():
		return "hysteria2"
	case m.IsTUIC():
		return "tuic"
	case m.IsAnyTLS():
		return "anytls"
	case m.IsSOCKS5():
		return "socks5"
	case m.IsHTTP():
		return "http"
	default:
		return m.Config.Protocol
	}
}

// ActiveTransport 返回供状态栏、日志与诊断报告使用的当前活跃传输协议名称。
func (m *Mux) ActiveTransport() string { return m.Mode() }

// SupportsUDP 报告当前节点协议是否支持 UDP 中继转发：
//   - TXWarp / VLESS / AnyTLS 通过各自 TCP 隧道承载 UDP，直连与链式模式均支持；
//   - Hysteria 2 / TUIC v5 / SOCKS5 在非链式模式下支持原生 UDP 转发。
func (m *Mux) SupportsUDP() bool {
	if m.IsWarp() || m.IsVLESS() || m.IsAnyTLS() {
		return true
	}
	if m.Upstream() != nil {
		return false
	}
	return m.IsHy2() || m.IsTUIC() || m.IsSOCKS5()
}

// Prewarm 在后台预先建立 TXWarp 备用条带，降低首包建流延迟；链式场景先预热前置节点。
func (m *Mux) Prewarm() {
	if front := m.Upstream(); front != nil {
		front.Prewarm()
	}
	if !m.prewarmed.CompareAndSwap(false, true) {
		return
	}
	if m.IsWarp() {
		if wc, err := m.warpClient(); err == nil {
			wc.Prewarm()
		}
	}
}

// Probe 执行一次独立的端到端握手、认证与 RTT 测速（不复用现有会话）。
func (m *Mux) Probe(ctx context.Context) (time.Duration, error) {
	switch {
	case m.IsWarp():
		return m.ProbeWarp(ctx)
	case m.IsVLESS():
		return m.ProbeVLESS(ctx)
	case m.IsHy2():
		return m.ProbeHy2(ctx)
	case m.IsTUIC():
		return m.ProbeTUIC(ctx)
	case m.IsAnyTLS():
		return m.ProbeAnyTLS(ctx)
	case m.IsSOCKS5():
		return m.ProbeSOCKS5(ctx)
	case m.IsHTTP():
		return m.ProbeHTTP(ctx)
	default:
		return 0, errors.New("unsupported transport protocol")
	}
}

// CheckHealth 优先复用活跃长连接或条带执行轻量探活（0 新增握手），断线时再重建。
func (m *Mux) CheckHealth(ctx context.Context) (time.Duration, error) {
	switch {
	case m.IsWarp():
		return m.CheckWarpHealth(ctx)
	case m.IsVLESS():
		return m.ProbeVLESS(ctx)
	case m.IsHy2():
		return m.CheckHy2Health(ctx)
	case m.IsTUIC():
		return m.CheckTUICHealth(ctx)
	case m.IsAnyTLS():
		return m.CheckAnyTLSHealth(ctx)
	case m.IsSOCKS5():
		return m.ProbeSOCKS5(ctx)
	case m.IsHTTP():
		return m.ProbeHTTP(ctx)
	default:
		return 0, errors.New("unsupported transport protocol")
	}
}

// IsSecurityError 报告错误是否为不可重试的证书指纹或 REALITY 密码学校验失败。
func IsSecurityError(e error) bool { return securityError(e) }

func securityError(e error) bool {
	var a x509.UnknownAuthorityError
	var b x509.HostnameError
	var c x509.CertificateInvalidError
	var d *tls.CertificateVerificationError
	var g *config.CertPinError
	var h *vless.RealityAuthError
	return errors.As(e, &a) || errors.As(e, &b) || errors.As(e, &c) || errors.As(e, &d) || errors.As(e, &g) || errors.As(e, &h)
}

type Tunnel struct {
	io.Reader
	io.Writer
	closeWrite       func() error
	close            func() error
	setDeadline      func(time.Time) error
	setReadDeadline  func(time.Time) error
	setWriteDeadline func(time.Time) error
	visionDirect     func() bool
	transport        string
	carrierID        string
}

func (t *Tunnel) CloseWrite() error { return t.closeWrite() }
func (t *Tunnel) Close() error      { return t.close() }
func (t *Tunnel) SetDeadline(v time.Time) error {
	if t.setDeadline != nil {
		return t.setDeadline(v)
	}
	return nil
}
func (t *Tunnel) SetReadDeadline(v time.Time) error {
	if t.setReadDeadline != nil {
		return t.setReadDeadline(v)
	}
	return t.SetDeadline(v)
}
func (t *Tunnel) SetWriteDeadline(v time.Time) error {
	if t.setWriteDeadline != nil {
		return t.setWriteDeadline(v)
	}
	return t.SetDeadline(v)
}

type tunnelNetConn struct {
	*Tunnel
	remote net.Addr
}

func (c *tunnelNetConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *tunnelNetConn) RemoteAddr() net.Addr { return c.remote }

type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

// DialConn 打开经当前 Mux 转发的 TCP 隧道并包装为标准 net.Conn（供链式下游协议直接作为拨号通道使用）。
func (m *Mux) DialConn(ctx context.Context, target string) (net.Conn, error) {
	t, err := m.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	return &tunnelNetConn{Tunnel: t, remote: stringAddr(target)}, nil
}
func (t *Tunnel) Transport() string { return t.transport }

// VisionDirect reports whether both read and write directions of this tunnel
// have peeled off outer TLS and switched to raw TCP direct splice.
func (t *Tunnel) VisionDirect() bool { return t.visionDirect != nil && t.visionDirect() }

type RequestError struct {
	Status int
	Known  bool
}

func (e *RequestError) Error() string {
	if !e.Known {
		return "proxy request rejected; authentication or protocol not confirmed"
	}
	return fmt.Sprintf("proxy request failed: HTTP %d", e.Status)
}

func (m *Mux) recordOpenFailure(ctx context.Context, stage string, err error) {
	if err == nil {
		return
	}
	fields := errorFields(err)
	fields["stage"] = stage
	m.event(ctx, "connection_open_failed", fields)
	flowFrom(ctx).failure(stage, err)
}

func (m *Mux) openTCPByProtocol(ctx context.Context, target string, waitAck bool) (*Tunnel, error) {
	if _, p, e := net.SplitHostPort(target); e != nil || p == "" {
		return nil, errors.New("invalid target")
	}
	var (
		t   *Tunnel
		err error
	)
	switch {
	case m.IsWarp():
		t, err = m.openWarpTCP(ctx, target, waitAck)
	case m.IsVLESS():
		t, err = m.openVLESSTCP(ctx, target)
	case m.IsHy2():
		t, err = m.openHy2TCP(ctx, target)
	case m.IsTUIC():
		t, err = m.openTUICTCP(ctx, target)
	case m.IsAnyTLS():
		t, err = m.openAnyTLSTCP(ctx, target)
	case m.IsSOCKS5():
		t, err = m.openSOCKS5TCP(ctx, target)
	case m.IsHTTP():
		t, err = m.openHTTPTCP(ctx, target)
	default:
		err = errors.New("unsupported transport protocol")
	}
	if err != nil {
		m.recordOpenFailure(ctx, "open_tcp", err)
	}
	return t, err
}

func (m *Mux) OpenTCP(ctx context.Context, target string) (*Tunnel, error) {
	return m.openTCPByProtocol(ctx, target, true)
}

func (m *Mux) OpenTCPFast(ctx context.Context, target string) (*Tunnel, error) {
	return m.openTCPByProtocol(ctx, target, false)
}

func (m *Mux) OpenUDP(ctx context.Context, target string) (PacketTransport, error) {
	if _, p, e := net.SplitHostPort(target); e != nil || p == "" {
		return nil, errors.New("invalid udp target")
	}
	var (
		us  PacketTransport
		err error
	)
	switch {
	case m.IsWarp():
		us, err = m.openWarpUDP(ctx, target)
	case m.IsVLESS():
		us, err = m.openVLESSUDP(ctx, target)
	case m.IsHy2():
		us, err = m.openHy2UDP(ctx, target)
	case m.IsTUIC():
		us, err = m.openTUICUDP(ctx, target)
	case m.IsAnyTLS():
		us, err = m.openAnyTLSUDP(ctx, target)
	case m.IsSOCKS5() && m.Upstream() == nil:
		us, err = m.openSOCKS5UDP(ctx, target)
	default:
		m.Stats.UDPDropped.Add(1)
		m.recordOpenFailure(ctx, "open_udp", errUDPDisabled)
		return nil, errUDPDisabled
	}
	if err != nil {
		m.recordOpenFailure(ctx, "open_udp", err)
	}
	return us, err
}

func (m *Mux) Close() error {
	m.closed.Store(true)
	m.closeWarp()
	m.closeVLESS()
	m.closeHy2()
	m.closeTUIC()
	m.closeAnyTLS()
	m.closeSOCKS5()
	m.closeHTTP()
	if front := m.Upstream(); front != nil {
		_ = front.Close()
	}
	return nil
}
