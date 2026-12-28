package client

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/674542449/tunnelx-lite/internal/proxyclient"
)

// IsSOCKS5 报告当前 Mux 是否使用 SOCKS5 出站代理协议。
func (m *Mux) IsSOCKS5() bool {
	return m.Config.Transport == "socks5" || m.Config.Protocol == "socks5"
}

// IsHTTP 报告当前 Mux 是否使用 HTTP/HTTPS (CONNECT) 出站代理协议。
func (m *Mux) IsHTTP() bool {
	return m.Config.Transport == "http" || m.Config.Protocol == "http"
}

func (m *Mux) dialServerHost() string {
	if ip := strings.TrimSpace(m.Config.ServerIP); ip != "" {
		return ip
	}
	return strings.TrimSpace(m.Config.TargetHost)
}

func (m *Mux) socks5Client() (*proxyclient.SOCKS5Client, error) {
	m.socks5Mu.Lock()
	defer m.socks5Mu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.socks5 != nil {
		return m.socks5, nil
	}
	sc, err := proxyclient.NewSOCKS5(proxyclient.SOCKS5Config{
		ServerAddr:     net.JoinHostPort(m.dialServerHost(), strconv.Itoa(m.Config.Port)),
		Username:       m.Config.Username,
		Password:       m.Config.Token,
		ConnectTimeout: m.Config.Timeout(),
		LocalAddr:      m.bindAddr,
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
	})
	if err != nil {
		return nil, err
	}
	m.socks5 = sc
	return sc, nil
}

func (m *Mux) httpClient() (*proxyclient.HTTPClient, error) {
	m.httpMu.Lock()
	defer m.httpMu.Unlock()
	if m.closed.Load() {
		return nil, errors.New("client closed")
	}
	if m.httpc != nil {
		return m.httpc, nil
	}
	hc, err := proxyclient.NewHTTP(proxyclient.HTTPConfig{
		ServerAddr:     net.JoinHostPort(m.dialServerHost(), strconv.Itoa(m.Config.Port)),
		Username:       m.Config.Username,
		Password:       m.Config.Token,
		TLS:            m.Config.TLS,
		ServerName:     m.Config.ServerName,
		PinSHA256:      m.Config.CertPin,
		Insecure:       m.Config.Insecure,
		ConnectTimeout: m.Config.Timeout(),
		LocalAddr:      m.bindAddr,
		Control:        m.dynamicUplinkControl(),
		DialContext:    m.upstreamDialContext(),
	})
	if err != nil {
		return nil, err
	}
	m.httpc = hc
	return hc, nil
}

// ProbeSOCKS5 执行一次 SOCKS5 握手与鉴权探活并测量 RTT。
func (m *Mux) ProbeSOCKS5(ctx context.Context) (time.Duration, error) {
	sc, err := m.socks5Client()
	if err != nil {
		return 0, err
	}
	rtt, err := sc.Probe(ctx)
	if err == nil {
		m.Stats.SOCKS5Dials.Store(sc.DialCount())
	}
	return rtt, err
}

// ProbeHTTP 执行一次 HTTP/HTTPS CONNECT 探活并测量 RTT。
func (m *Mux) ProbeHTTP(ctx context.Context) (time.Duration, error) {
	hc, err := m.httpClient()
	if err != nil {
		return 0, err
	}
	rtt, err := hc.Probe(ctx)
	if err == nil {
		m.Stats.HTTPDials.Store(hc.DialCount())
	}
	return rtt, err
}

func (m *Mux) openSOCKS5TCP(ctx context.Context, target string) (*Tunnel, error) {
	sc, err := m.socks5Client()
	if err != nil {
		return nil, err
	}
	conn, err := sc.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.SOCKS5Streams.Add(1)
	m.Stats.SOCKS5Dials.Store(sc.DialCount())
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
		transport:        "socks5",
		carrierID:        "socks5",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) openSOCKS5UDP(ctx context.Context, target string) (PacketTransport, error) {
	sc, err := m.socks5Client()
	if err != nil {
		return nil, err
	}
	us, err := sc.OpenUDP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.UDPStreams.Add(1)
	m.Stats.SOCKS5Dials.Store(sc.DialCount())
	flowFrom(ctx).openedOn(&Tunnel{transport: "socks5", carrierID: "socks5"})
	return us, nil
}

func (m *Mux) openHTTPTCP(ctx context.Context, target string) (*Tunnel, error) {
	hc, err := m.httpClient()
	if err != nil {
		return nil, err
	}
	conn, err := hc.OpenTCP(ctx, target)
	if err != nil {
		return nil, err
	}
	m.Stats.HTTPStreams.Add(1)
	m.Stats.HTTPDials.Store(hc.DialCount())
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
		transport:        "http",
		carrierID:        "http",
	}
	flowFrom(ctx).openedOn(t)
	return t, nil
}

func (m *Mux) closeSOCKS5() {
	m.socks5Mu.Lock()
	m.socks5 = nil
	m.socks5Mu.Unlock()
}

func (m *Mux) closeHTTP() {
	m.httpMu.Lock()
	m.httpc = nil
	m.httpMu.Unlock()
}
