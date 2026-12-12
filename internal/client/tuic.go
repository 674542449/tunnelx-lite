package client

import (
	"context"
	"errors"
	"time"

	"github.com/674542449/tunnelx-lite/internal/tuic"
)

// IsTUIC 报告当前 Mux 是否运行在 TUIC v5 (QUIC/UDP) 协议上。
func (m *Mux) IsTUIC() bool {
	return m.Config.Transport == "tuic" || m.Config.Protocol == "tuic"
}

func (m *Mux) tuicClient() (*tuic.Client, error) {
	m.tuicMu.Lock()
	defer m.tuicMu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.tuic != nil {
		return m.tuic, nil
	}
	tc, err := tuic.NewClient(tuic.ClientConfig{
		ServerIP:     m.Config.ServerIP,
		Port:         m.Config.Port,
		UUID:         m.Config.UUID,
		Password:     m.Config.Token,
		ServerName:   m.Config.ServerName,
		PinSHA256:    m.Config.CertPin,
		Insecure:     m.Config.Insecure,
		ALPN:         m.Config.ALPN,
		UDPRelayMode: m.Config.UDPRelayMode,
		Control:      m.dynamicUplinkControl(),
	})
	if err != nil {
		return nil, err
	}
	m.tuic = tc
	return tc, nil
}

// EnsureTUICSession 建立/确认活跃 TUIC v5 QUIC 连接与 EKM 认证可用。
func (m *Mux) EnsureTUICSession(ctx context.Context) error {
	tc, err := m.tuicClient()
	if err != nil {
		return err
	}
	_, err = tc.CheckHealth(ctx)
	m.Stats.TUICDials.Store(tc.DialCount())
	return err
}

// ProbeTUIC 执行一次独立的 TUIC v5 握手与 EKM 认证并测量 RTT。
func (m *Mux) ProbeTUIC(ctx context.Context) (time.Duration, error) {
	tc, err := tuic.NewClient(tuic.ClientConfig{
		ServerIP:     m.Config.ServerIP,
		Port:         m.Config.Port,
		UUID:         m.Config.UUID,
		Password:     m.Config.Token,
		ServerName:   m.Config.ServerName,
		PinSHA256:    m.Config.CertPin,
		Insecure:     m.Config.Insecure,
		ALPN:         m.Config.ALPN,
		UDPRelayMode: m.Config.UDPRelayMode,
		Control:      m.dynamicUplinkControl(),
	})
	if err != nil {
		return 0, err
	}
	defer tc.Close()
	return tc.Probe(ctx)
}

// CheckTUICHealth 优先复用活跃 TUIC v5 QUIC 会话探活（0 新增握手）。
func (m *Mux) CheckTUICHealth(ctx context.Context) (time.Duration, error) {
	tc, err := m.tuicClient()
	if err != nil {
		return 0, err
	}
	rtt, err := tc.CheckHealth(ctx)
	m.Stats.TUICDials.Store(tc.DialCount())
	return rtt, err
}

func (m *Mux) openTUICTCP(ctx context.Context, target string) (*Tunnel, error) {
	tc, err := m.tuicClient()
	if err != nil {
		return nil, err
	}
	conn, err := tc.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.TUICStreams.Add(1)
	m.Stats.TUICDials.Store(tc.DialCount())
	t := &Tunnel{
		Reader: conn,
		Writer: conn,
		closeWrite: func() error {
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				return cw.CloseWrite()
			}
			return nil
		},
		close:            conn.Close,
		setDeadline:      conn.SetDeadline,
		setReadDeadline:  conn.SetReadDeadline,
		setWriteDeadline: conn.SetWriteDeadline,
		transport:        "tuic",
		carrierID:        "tuic",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openTUICUDP(ctx context.Context, target string) (PacketTransport, error) {
	tc, err := m.tuicClient()
	if err != nil {
		return nil, err
	}
	us, err := tc.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.TUICDials.Store(tc.DialCount())
	return us, nil
}

func (m *Mux) resetTUICCarriers() {
	m.tuicMu.Lock()
	tc := m.tuic
	m.tuicMu.Unlock()
	if tc != nil {
		tc.ResetCarriers()
	}
}

func (m *Mux) closeTUIC() {
	m.tuicMu.Lock()
	tc := m.tuic
	m.tuic = nil
	m.tuicMu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
}
