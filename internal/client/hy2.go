package client

import (
	"context"
	"errors"
	"time"

	"github.com/674542449/tunnelx-lite/internal/hy2"
)

// IsHy2 报告当前 Mux 是否运行在 Hysteria 2 (QUIC/UDP) 协议上。
func (m *Mux) IsHy2() bool {
	return m.Config.Transport == "hysteria2" || m.Config.Protocol == "hysteria2"
}

func (m *Mux) hy2Client() (*hy2.Client, error) {
	m.hy2Mu.Lock()
	defer m.hy2Mu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.hy2 != nil {
		return m.hy2, nil
	}
	hc, err := hy2.NewClient(hy2.ClientConfig{
		ServerIP:     m.Config.ServerIP,
		Port:         m.Config.Port,
		Password:     m.Config.Token,
		ServerName:   m.Config.ServerName,
		PinSHA256:    m.Config.CertPin,
		Insecure:     m.Config.Insecure,
		Obfs:         m.Config.Obfs,
		ObfsPassword: m.Config.ObfsPassword,
		UpMbps:       m.Config.UpMbps,
		DownMbps:     m.Config.DownMbps,
		Control:      m.dynamicUplinkControl(),
	})
	if err != nil {
		return nil, err
	}
	m.hy2 = hc
	return hc, nil
}

// EnsureHy2Session 建立/确认活跃 Hysteria 2 QUIC 连接认证可用。
func (m *Mux) EnsureHy2Session(ctx context.Context) error {
	hc, err := m.hy2Client()
	if err != nil {
		return err
	}
	_, err = hc.CheckHealth(ctx)
	m.Stats.Hy2Dials.Store(hc.DialCount())
	return err
}

// ProbeHy2 执行一次独立的 Hysteria 2 QUIC 握手认证并测量 RTT。
func (m *Mux) ProbeHy2(ctx context.Context) (time.Duration, error) {
	hc, err := hy2.NewClient(hy2.ClientConfig{
		ServerIP:     m.Config.ServerIP,
		Port:         m.Config.Port,
		Password:     m.Config.Token,
		ServerName:   m.Config.ServerName,
		PinSHA256:    m.Config.CertPin,
		Insecure:     m.Config.Insecure,
		Obfs:         m.Config.Obfs,
		ObfsPassword: m.Config.ObfsPassword,
		UpMbps:       m.Config.UpMbps,
		DownMbps:     m.Config.DownMbps,
		Control:      m.dynamicUplinkControl(),
	})
	if err != nil {
		return 0, err
	}
	defer hc.Close()
	return hc.Probe(ctx)
}

// CheckHy2Health 优先复用活跃 Hysteria 2 QUIC 会话探活（0 新增握手）。
func (m *Mux) CheckHy2Health(ctx context.Context) (time.Duration, error) {
	hc, err := m.hy2Client()
	if err != nil {
		return 0, err
	}
	rtt, err := hc.CheckHealth(ctx)
	m.Stats.Hy2Dials.Store(hc.DialCount())
	return rtt, err
}

func (m *Mux) openHy2TCP(ctx context.Context, target string) (*Tunnel, error) {
	hc, err := m.hy2Client()
	if err != nil {
		return nil, err
	}
	conn, err := hc.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.Hy2Streams.Add(1)
	m.Stats.Hy2Dials.Store(hc.DialCount())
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
		transport:        "hysteria2",
		carrierID:        "hysteria2",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openHy2UDP(ctx context.Context, target string) (PacketTransport, error) {
	hc, err := m.hy2Client()
	if err != nil {
		return nil, err
	}
	us, err := hc.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.Hy2Dials.Store(hc.DialCount())
	return us, nil
}

func (m *Mux) resetHy2Carriers() {
	m.hy2Mu.Lock()
	hc := m.hy2
	m.hy2Mu.Unlock()
	if hc != nil {
		hc.ResetCarriers()
	}
}

func (m *Mux) closeHy2() {
	m.hy2Mu.Lock()
	hc := m.hy2
	m.hy2 = nil
	m.hy2Mu.Unlock()
	if hc != nil {
		_ = hc.Close()
	}
}
