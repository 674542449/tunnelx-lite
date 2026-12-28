package client

import (
	"context"
	"errors"
	"time"

	"github.com/674542449/tunnelx-lite/internal/anytls"
)

// IsAnyTLS 报告当前 Mux 是否运行在 AnyTLS 协议上。
func (m *Mux) IsAnyTLS() bool {
	return m.Config.Transport == "anytls" || m.Config.Protocol == "anytls"
}

func (m *Mux) anytlsClient() (*anytls.Client, error) {
	m.anytlsMu.Lock()
	defer m.anytlsMu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.anytls != nil {
		return m.anytls, nil
	}
	ac, err := anytls.NewClient(anytls.ClientConfig{
		ServerIP:       m.Config.ServerIP,
		TargetHost:     m.Config.TargetHost,
		Port:           m.Config.Port,
		Password:       m.Config.Token,
		ServerName:     m.Config.ServerName,
		PinSHA256:      m.Config.CertPin,
		Insecure:       m.Config.Insecure,
		ConnectTimeout: m.Config.Timeout(),
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
	})
	if err != nil {
		return nil, err
	}
	m.anytls = ac
	return ac, nil
}

// EnsureAnyTLSSession 建立/确认活跃 AnyTLS 会话池可用。
func (m *Mux) EnsureAnyTLSSession(ctx context.Context) error {
	ac, err := m.anytlsClient()
	if err != nil {
		return err
	}
	_, err = ac.CheckHealth(ctx)
	m.Stats.AnyTLSDials.Store(ac.DialCount())
	return err
}

// ProbeAnyTLS 执行一次独立的 AnyTLS 握手认证探活并测量 RTT。
func (m *Mux) ProbeAnyTLS(ctx context.Context) (time.Duration, error) {
	ac, err := anytls.NewClient(anytls.ClientConfig{
		ServerIP:       m.Config.ServerIP,
		TargetHost:     m.Config.TargetHost,
		Port:           m.Config.Port,
		Password:       m.Config.Token,
		ServerName:     m.Config.ServerName,
		PinSHA256:      m.Config.CertPin,
		Insecure:       m.Config.Insecure,
		ConnectTimeout: m.Config.Timeout(),
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
	})
	if err != nil {
		return 0, err
	}
	defer ac.Close()
	return ac.Probe(ctx)
}

// CheckAnyTLSHealth 优先复用活跃 AnyTLS 会话执行探活（0 新增 TLS 握手）。
func (m *Mux) CheckAnyTLSHealth(ctx context.Context) (time.Duration, error) {
	ac, err := m.anytlsClient()
	if err != nil {
		return 0, err
	}
	rtt, err := ac.CheckHealth(ctx)
	m.Stats.AnyTLSDials.Store(ac.DialCount())
	return rtt, err
}

func (m *Mux) openAnyTLSTCP(ctx context.Context, target string) (*Tunnel, error) {
	ac, err := m.anytlsClient()
	if err != nil {
		return nil, err
	}
	conn, err := ac.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.AnyTLSStreams.Add(1)
	m.Stats.AnyTLSDials.Store(ac.DialCount())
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
		transport:        "anytls",
		carrierID:        "anytls",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openAnyTLSUDP(ctx context.Context, target string) (PacketTransport, error) {
	ac, err := m.anytlsClient()
	if err != nil {
		return nil, err
	}
	us, err := ac.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.AnyTLSDials.Store(ac.DialCount())
	flowFrom(ctx).openedOn(&Tunnel{transport: "anytls", carrierID: "anytls"})
	return us, nil
}

func (m *Mux) resetAnyTLSCarriers() {
	m.anytlsMu.Lock()
	ac := m.anytls
	m.anytlsMu.Unlock()
	if ac != nil {
		ac.ResetCarriers()
	}
}

func (m *Mux) closeAnyTLS() {
	m.anytlsMu.Lock()
	ac := m.anytls
	m.anytls = nil
	m.anytlsMu.Unlock()
	if ac != nil {
		_ = ac.Close()
	}
}
