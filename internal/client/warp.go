package client

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

// PacketTransport 是代理 UDP 转发流的通用接口（兼容 HTTP/2 Capsule 与 TXWarp 原生数据报通道）。
type PacketTransport interface {
	Send([]byte) error
	Receive(context.Context) ([]byte, error)
	Close() error
}

// IsWarp 报告当前 Mux 是否运行在全新自研二进制多路流 TCP 协议（TXWarp）上。
func (m *Mux) IsWarp() bool {
	return m.Config.Transport == "warp" || m.Config.Protocol == "txwarp"
}

func (m *Mux) warpRealityDialer() func(context.Context) (net.Conn, error) {
	if m.Config.RealityPublicKey == "" || m.Config.ServerName == "" {
		return nil
	}
	return func(ctx context.Context) (net.Conn, error) {
		return vless.DialRealityConn(ctx, vless.RealityDialConfig{
			ServerIP:       m.Config.ServerIP,
			TargetHost:     m.Config.TargetHost,
			Port:           m.Config.Port,
			PublicKey:      m.Config.RealityPublicKey,
			ShortID:        m.Config.RealityShortID,
			ServerName:     m.Config.ServerName,
			Fingerprint:    m.Config.RealityFingerprint,
			ConnectTimeout: m.Config.Timeout(),
			LocalAddr:      m.bindAddr,
			Control:        m.dynamicUplinkControl(),
			DialContext:    m.upstreamDialContext(),
			TuneConn:       tuneCarrierTCP,
		})
	}
}

func (m *Mux) warpClient() (*warp.Client, error) {
	m.warpMu.Lock()
	defer m.warpMu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.warp != nil {
		return m.warp, nil
	}
	wc, err := warp.NewClient(warp.ClientConfig{
		ServerIP:       m.Config.ServerIP,
		TargetHost:     m.Config.TargetHost,
		Port:           m.Config.Port,
		Token:          m.Config.Token,
		PublicKey:      m.Config.WarpPublicKey,
		Stripes:        4,
		ConnectTimeout: m.Config.Timeout(),
		LocalAddr:      m.bindAddr,
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
		RealityDialer:  m.warpRealityDialer(),
	})
	if err != nil {
		return nil, err
	}
	m.warp = wc
	return wc, nil
}

// EnsureWarpSession 建立并验证 TXWarp 加密条带会话（1-RTT 双重 X25519 前向安全双向认证）。
func (m *Mux) EnsureWarpSession(ctx context.Context) error {
	wc, err := m.warpClient()
	if err != nil {
		return err
	}
	_, err = wc.EnsureSession(ctx)
	if err == nil {
		m.Stats.WarpDials.Store(wc.DialCount())
	}
	return err
}

// ProbeWarp 执行一次独立的握手与加密 Ping 探活，精确测量 RTT 且不干扰现有业务流。
func (m *Mux) ProbeWarp(ctx context.Context) (time.Duration, error) {
	wc, err := warp.NewClient(warp.ClientConfig{
		ServerIP:       m.Config.ServerIP,
		TargetHost:     m.Config.TargetHost,
		Port:           m.Config.Port,
		Token:          m.Config.Token,
		PublicKey:      m.Config.WarpPublicKey,
		Stripes:        1,
		ConnectTimeout: m.Config.Timeout(),
		LocalAddr:      m.bindAddr,
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
		RealityDialer:  m.warpRealityDialer(),
	})
	if err != nil {
		return 0, err
	}
	defer wc.Close()
	return wc.Probe(ctx)
}

// CheckWarpHealth 优先复用现有 TXWarp 活跃条带执行 Ping 探活（零新增 TCP/TLS 握手），
// 仅在连接池为空时建立并保留新条带，避免高频新建短连接握手触发动态黑洞。
func (m *Mux) CheckWarpHealth(ctx context.Context) (time.Duration, error) {
	wc, err := m.warpClient()
	if err != nil {
		return 0, err
	}
	rtt, err := wc.PingOrProbe(ctx)
	m.Stats.WarpDials.Store(wc.DialCount())
	return rtt, err
}

func (m *Mux) openWarpTCP(ctx context.Context, target string, waitAck bool) (*Tunnel, error) {
	wc, err := m.warpClient()
	if err != nil {
		return nil, err
	}
	st, err := wc.OpenStream(ctx, target, waitAck)
	if err != nil {
		var oe *warp.OpenStreamError
		if errors.As(err, &oe) {
			status := 502
			switch oe.Status {
			case warp.OpenStatusForbidden:
				status = 403
			case warp.OpenStatusTimeout:
				status = 504
			}
			return nil, &RequestError{Status: status, Known: true}
		}
		return nil, err
	}
	m.Stats.WarpStreams.Add(1)
	m.Stats.WarpDials.Store(wc.DialCount())
	t := &Tunnel{
		Reader:           st,
		Writer:           st,
		closeWrite:       st.CloseWrite,
		close:            st.Close,
		setDeadline:      st.SetDeadline,
		setReadDeadline:  st.SetReadDeadline,
		setWriteDeadline: st.SetWriteDeadline,
		transport:        "txwarp",
		carrierID:        "warp",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openWarpUDP(ctx context.Context, target string) (PacketTransport, error) {
	wc, err := m.warpClient()
	if err != nil {
		return nil, err
	}
	u, err := wc.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.WarpDials.Store(wc.DialCount())
	flowFrom(ctx).openedOn(&Tunnel{transport: "txwarp", carrierID: "warp"})
	return u, nil
}

func (m *Mux) resetWarpCarriers() {
	m.warpMu.Lock()
	wc := m.warp
	m.warpMu.Unlock()
	if wc != nil {
		wc.ResetCarriers()
	}
}

func (m *Mux) closeWarp() {
	m.warpMu.Lock()
	wc := m.warp
	m.warp = nil
	m.warpMu.Unlock()
	if wc != nil {
		_ = wc.Close()
	}
}
