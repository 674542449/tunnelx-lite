package client

import (
	"context"
	"errors"
	"time"

	"github.com/674542449/tunnelx-lite/internal/vless"
)

// IsVLESS 报告当前 Mux 是否运行在标准 VLESS + REALITY 传输协议上。
func (m *Mux) IsVLESS() bool {
	return m.Config.Transport == "vless" || m.Config.Protocol == "vless"
}

func (m *Mux) vlessClient() (*vless.Client, error) {
	m.vlessMu.Lock()
	defer m.vlessMu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.vless != nil {
		return m.vless, nil
	}
	vc, err := vless.NewClient(vless.ClientConfig{
		ServerIP:       m.Config.ServerIP,
		TargetHost:     m.Config.TargetHost,
		Port:           m.Config.Port,
		UUID:           m.Config.Token,
		PublicKey:      m.Config.RealityPublicKey,
		ShortID:        m.Config.RealityShortID,
		ServerName:     m.Config.ServerName,
		Fingerprint:    m.Config.RealityFingerprint,
		Flow:           m.Config.VLESSFlow,
		ConnectTimeout: m.Config.Timeout(),
		LocalAddr:      m.bindAddr,
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
		TuneConn:       tuneCarrierTCP,
	})
	if err != nil {
		return nil, err
	}
	m.vless = vc
	return vc, nil
}

// ProbeVLESS 执行一次 1-RTT REALITY 握手校验并测量往返延迟。
func (m *Mux) ProbeVLESS(ctx context.Context) (time.Duration, error) {
	vc, err := m.vlessClient()
	if err != nil {
		return 0, err
	}
	rtt, err := vc.Probe(ctx)
	if err == nil {
		m.Stats.VLESSDials.Store(vc.DialCount())
	}
	return rtt, err
}

func (m *Mux) openVLESSTCP(ctx context.Context, target string) (*Tunnel, error) {
	vc, err := m.vlessClient()
	if err != nil {
		return nil, err
	}
	conn, _, err := vc.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.VLESSStreams.Add(1)
	m.Stats.VLESSDials.Store(vc.DialCount())

	closeWriteFn := func() error {
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		return nil
	}
	var visionDirectFn func() bool
	if visionConn, ok := conn.(*vless.VisionConn); ok {
		visionDirectFn = func() bool {
			return visionConn.IsReadDirect() && visionConn.IsWriteDirect()
		}
	}
	t := &Tunnel{
		Reader:           conn,
		Writer:           conn,
		closeWrite:       closeWriteFn,
		close:            conn.Close,
		setDeadline:      conn.SetDeadline,
		setReadDeadline:  conn.SetReadDeadline,
		setWriteDeadline: conn.SetWriteDeadline,
		visionDirect:     visionDirectFn,
		transport:        "vless",
		carrierID:        "vless",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openVLESSUDP(ctx context.Context, target string) (PacketTransport, error) {
	vc, err := m.vlessClient()
	if err != nil {
		return nil, err
	}
	us, err := vc.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.VLESSDials.Store(vc.DialCount())
	flowFrom(ctx).openedOn(&Tunnel{transport: "vless", carrierID: "vless"})
	return us, nil
}

func (m *Mux) closeVLESS() {
	m.vlessMu.Lock()
	m.vless = nil
	m.vlessMu.Unlock()
}
