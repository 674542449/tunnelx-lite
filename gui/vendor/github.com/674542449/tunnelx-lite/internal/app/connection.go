package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/share"
	"github.com/674542449/tunnelx-lite/internal/tunmode"
	"github.com/674542449/tunnelx-lite/internal/vless"
)

func (e *Engine) CancelConnect() error {
	e.mu.Lock()
	e.stopRecoveryLocked()
	if cancel := e.connectCancel; cancel != nil {
		e.stage = "cancelling"
		cancel()
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) connectionStage(ctx context.Context, attempt uint64, stage string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.connectID != attempt || !e.connecting {
		return context.Canceled
	}
	if e.stage != "cancelling" {
		e.stage = stage
	}
	return ctx.Err()
}

// RecoverProxy is the user's explicit recovery request.
func (e *Engine) RecoverProxy() error { return e.recoverIdle(true) }

// RestoreProxyAtStartup never discards a snapshot when another program has
// replaced the proxy; only an explicit RecoverProxy may do that.
func (e *Engine) RestoreProxyAtStartup() error { return e.recoverIdle(false) }

func (e *Engine) recoverIdle(confirmed bool) error {
	if !e.lifecycle.TryLock() {
		return errors.New("请先断开或取消连接")
	}
	defer e.lifecycle.Unlock()
	e.mu.Lock()
	active := e.mux != nil || e.connecting || e.recovering
	e.mu.Unlock()
	if active {
		return errors.New("请先断开连接再恢复系统代理")
	}
	if !confirmed {
		return e.recoverProxy()
	}
	err := errors.Join(e.system.RecoverOrphan(), tunmode.Recover(e.statePath("tun-state.json")))
	e.setProxyError(err)
	return err
}

func (e *Engine) recoverProxy() error {
	err := errors.Join(e.system.RestoreOrphan(), tunmode.Recover(e.statePath("tun-state.json")))
	e.setProxyError(err)
	return err
}

func (e *Engine) setProxyError(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.proxyRecoveryError = ""
	if err != nil {
		e.proxyRecoveryError = err.Error()
	}
}

// resolveHost keeps literal addresses and resolves a domain via anti-pollution DoH with system DNS fallback.
func resolveHost(ctx context.Context, host string) (string, error) {
	ip, err := client.ResolveServerHost(ctx, host)
	if err != nil || ip == "" {
		return "", fmt.Errorf("无法解析服务器域名 %s，请检查本地网络或改用 IP 分享链接", host)
	}
	return ip, nil
}

func (e *Engine) clientConfig(ctx context.Context, link share.Link) (config.Client, error) {
	ip, err := resolveHost(ctx, link.Host)
	if err != nil {
		return config.Client{}, err
	}
	e.mu.Lock()
	c := link.Client(ip)
	c.SOCKSListen, c.HTTPListen, c.WebListen, c.DeviceID = e.settings.SOCKS, e.settings.HTTP, e.settings.Web, e.deviceID
	if !link.IsWarp() && !link.IsVLESS() {
		c.Transport = e.preferences.transport()
	}
	e.mu.Unlock()
	return c, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func describeGatewayError(err error, externalTUN string, proto string) string {
	var realityErr *vless.RealityAuthError
	if errors.As(err, &realityErr) {
		return "REALITY 安全校验未通过：公钥（pbk）、ShortID（sid）或目标域名（sni）与服务器不匹配，请从管理面板重新复制分享链接"
	}
	var echErr *tls.ECHRejectionError
	if errors.As(err, &echErr) {
		return "ECH 加密握手被服务器拒绝：服务器密钥可能已更新，请从管理面板复制最新分享链接后重新导入"
	}
	var pinErr *config.CertPinError
	if errors.As(err, &pinErr) || client.IsSecurityError(err) {
		return "服务器证书校验未通过：分享链接与目标服务器不匹配，请核对后重新导入"
	}

	var errno syscall.Errno
	hasErrno := errors.As(err, &errno)
	if hasErrno && (uint32(errno) == 10061 || uint32(errno) == 111) {
		return "目标端口拒绝连接：请确认服务端已正常启动并监听对应端口"
	}

	var msg string
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || (hasErrno && (uint32(errno) == 10060 || uint32(errno) == 110)):
		switch proto {
		case "txwarp":
			msg = "TXWarp 握手超时：无法在规定时间内建立安全会话，请确认服务器地址与端口已放行，并核对最新分享链接"
		case "vless":
			msg = "REALITY 握手超时：无法在规定时间内收到服务器响应，请确认服务器地址、端口及目标域名配置正确"
		default:
			msg = "TLS 握手超时：无法在规定时间内收到服务器响应，请确认服务器地址与端口已放行；若该线路长期受限，建议从管理面板改用 TXWarp 分享链接"
		}
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || (hasErrno && (uint32(errno) == 10054 || uint32(errno) == 104 || uint32(errno) == 10053 || uint32(errno) == 103)):
		switch proto {
		case "txwarp":
			msg = "TXWarp 会话连接被远端或中间网络重置：请确认分享链接与服务器一致后稍后重试"
		case "vless":
			msg = "REALITY 连接被远端或中间网络重置：请核对 REALITY 公钥（pbk）与目标域名（sni）后稍后重试"
		default:
			msg = "安全连接被远端或中间网络重置：当前链路可能存在干扰或限流，请稍后重试，或从管理面板改用 TXWarp 分享链接"
		}
	default:
		switch proto {
		case "txwarp":
			msg = "无法建立 TXWarp 安全连接：请确认服务器端口已放行，并从管理面板复制最新分享链接"
		case "vless":
			msg = "无法建立 VLESS + REALITY 安全连接：请确认服务器端口已放行，并核对最新分享链接"
		default:
			msg = "无法与服务器建立安全连接：请确认服务器地址与端口已放行，并核对分享链接与目标服务器是否一致"
		}
	}

	if externalTUN != "" {
		msg += fmt.Sprintf("（检测到第三方虚拟网卡 %s 正在运行，建议先关闭其他代理软件的 TUN 模式后重试）", externalTUN)
	}
	return msg
}

// verifyGateway proves identity, key authentication and server data-plane readiness.
// Transient packet drops or connection resets are retried once automatically; security
// or authentication rejections fail immediately without retry.
func verifyGateway(ctx context.Context, m *client.Mux, externalTUN string) error {
	if m.IsWarp() {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			if attempt > 0 {
				m.ResetCarriers()
				if !sleepWithContext(ctx, 200*time.Millisecond) {
					return ctx.Err()
				}
			}
			probe, stop := context.WithTimeout(ctx, 12*time.Second)
			err := m.EnsureWarpSession(probe)
			stop()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				lastErr = err
				if client.IsSecurityError(err) {
					return errors.New(describeGatewayError(err, externalTUN, "txwarp"))
				}
				continue
			}
			admit, stopAdmit := context.WithTimeout(ctx, 8*time.Second)
			t, err := m.OpenTCP(admit, "127.0.0.1:9")
			stopAdmit()
			if err == nil {
				t.Close()
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var rejected *client.RequestError
			if errors.As(err, &rejected) && rejected.Known {
				return nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return errors.New(describeGatewayError(lastErr, externalTUN, "txwarp"))
		}
		return errors.New("TXWarp 通道验证超时，请检查服务器网络连通性")
	}

	if m.IsVLESS() {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			if attempt > 0 {
				if !sleepWithContext(ctx, 200*time.Millisecond) {
					return ctx.Err()
				}
			}
			probe, stop := context.WithTimeout(ctx, 12*time.Second)
			_, err := m.ProbeVLESS(probe)
			stop()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil {
				return nil
			}
			lastErr = err
			if client.IsSecurityError(err) || attempt == 1 {
				return errors.New(describeGatewayError(err, externalTUN, "vless"))
			}
		}
		if lastErr != nil {
			return errors.New(describeGatewayError(lastErr, externalTUN, "vless"))
		}
		return errors.New("REALITY 通道验证超时，请检查服务器网络连通性")
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			m.ResetCarriers()
			if !sleepWithContext(ctx, 200*time.Millisecond) {
				return ctx.Err()
			}
		}
		probe, stop := context.WithTimeout(ctx, 12*time.Second)
		res, err := m.PublicGET(probe)
		if res != nil {
			io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
			res.Body.Close()
		}
		stop()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			lastErr = err
			if client.IsSecurityError(err) || attempt == 1 {
				return errors.New(describeGatewayError(err, externalTUN, "txlite"))
			}
			continue
		}
		if res.StatusCode != 200 {
			if attempt == 1 {
				return errors.New(describeGatewayError(nil, externalTUN, "txlite"))
			}
			continue
		}
		if !m.LastECH.Load() {
			return errors.New("服务器未接受 ECH 加密握手，请确认分享链接与服务器配置一致")
		}

		admit, stopAdmit := context.WithTimeout(ctx, 10*time.Second)
		t, err := m.OpenTCP(admit, "127.0.0.1:9")
		stopAdmit()
		if err == nil {
			t.Close()
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var rejected *client.RequestError
		if errors.As(err, &rejected) && rejected.Known {
			return nil
		}
		if errors.As(err, &rejected) {
			return errors.New("密钥认证失败：服务器密钥可能已重置，请从管理面板复制最新分享链接后重新导入")
		}
		lastErr = err
		if client.IsSecurityError(err) {
			return errors.New(describeGatewayError(err, externalTUN, "txlite"))
		}
	}
	if lastErr != nil {
		return errors.New(describeGatewayError(lastErr, externalTUN, "txlite"))
	}
	return errors.New("服务器响应超时，请稍后重试或更换服务器")
}

func (e *Engine) Connect(id string, systemProxy bool) error {
	e.mu.Lock()
	e.stopRecoveryLocked()
	e.mu.Unlock()
	return e.connect(id, systemProxy, 0, false, nil)
}

// ConnectExternalTUN connects using an OS-managed TUN interface (such as
// Android VpnService + hev-socks5-tunnel) where our app's own outbound sockets
// already bypass the VPN via addDisallowedApplication.
func (e *Engine) ConnectExternalTUN(id string, dnsServers []string) error {
	e.mu.Lock()
	e.stopRecoveryLocked()
	e.mu.Unlock()
	return e.connect(id, false, 0, true, dnsServers)
}

// UpdateExternalDNS refreshes the physical upstream DNS servers reported by an
// external TUN manager (e.g. Android ConnectivityManager on Wi-Fi <-> 5G switch).
func (e *Engine) UpdateExternalDNS(dnsServers []string) {
	e.mu.Lock()
	liveProxy := e.proxy
	e.mu.Unlock()
	if liveProxy != nil && liveProxy.ExternalTUN {
		liveProxy.SetUplink(0, 0, dnsServers)
	}
}

// MigrateNetwork 在移动设备 Wi-Fi <-> 5G 切换时立即重置 TXWarp / TCP / H2 承载池以走新网卡重连。
func (e *Engine) MigrateNetwork() {
	e.mu.Lock()
	m := e.mux
	e.mu.Unlock()
	if m != nil {
		m.ResetCarriers()
	}
}

func (e *Engine) connect(id string, systemProxy bool, recovery uint64, externalTUN bool, externalDNS []string) (result error) {
	if e.shuttingDown.Load() {
		return errors.New("客户端正在退出")
	}
	e.mu.Lock()
	alreadyConnecting := recovery == 0 && e.connecting
	e.mu.Unlock()
	if alreadyConnecting {
		return errors.New("正在建立连接，请勿重复操作")
	}
	// 客户端刚启动恢复残留代理或刚点击断开时 lifecycle 可能短暂占用数秒，平滑排队等待而非立即报错失败
	if !e.lifecycle.LockTimeout(12 * time.Second) {
		return errors.New("正在处理连接请求，请稍后重试")
	}
	defer e.lifecycle.Unlock()
	if e.shuttingDown.Load() {
		return errors.New("客户端正在退出")
	}
	e.mu.Lock()
	if recovery != 0 && (!e.recovering || e.recoveryEpoch != recovery || e.recoveryContext.Err() != nil) {
		e.mu.Unlock()
		return context.Canceled
	}
	if e.mux != nil || e.connecting || e.stopping > 0 {
		e.mu.Unlock()
		return errors.New("请先断开当前连接")
	}
	server := e.findLocked(id)
	if server == nil {
		e.mu.Unlock()
		return errors.New("请先选择服务器节点")
	}
	link := server.Link
	ctx, cancel := context.WithCancel(context.Background())
	if recovery != 0 {
		stop := context.AfterFunc(e.recoveryContext, cancel)
		defer stop()
	}
	e.connectID++
	attempt := e.connectID
	e.connectCancel, e.connecting, e.stage, e.health = cancel, true, "restoring_proxy", Health{}
	e.nodeID, e.nodeName = id, link.Name
	mode, tunEnabled := e.preferences.ProxyMode, e.preferences.TUNEnabled || e.preferences.ProxyMode == routing.TUN
	if mode == routing.TUN {
		mode = routing.Global
	}
	rules, exceptions, presets, dnsCfg := e.rules, joinLines(e.preferences.DirectDomains), append([]string(nil), e.preferences.DirectPresets...), e.preferences.dnsConfig()
	e.mu.Unlock()
	var m *client.Mux
	var p *client.Proxy
	var l *diagnostics.Logger
	var tun *tunmode.Manager
	enabled, committed := false, false
	defer func() {
		cancel()
		if !committed {
			if tun != nil {
				tunWait := 20 * time.Second
				if e.shuttingDown.Load() {
					tunWait = 5 * time.Second
				}
				result = errors.Join(result, tun.CloseTimeout(tunWait))
			}
			if enabled {
				err := e.system.Restore()
				e.setProxyError(err)
				result = errors.Join(result, err)
			}
			if p != nil {
				p.Close()
			} else if m != nil {
				m.Close()
			}
			if l != nil {
				l.Close()
			}
		}
		e.mu.Lock()
		if e.connectID == attempt {
			e.connecting, e.connectCancel = false, nil
			if !committed {
				e.stage, e.nodeID, e.nodeName = "disconnected", "", ""
			}
		}
		e.mu.Unlock()
		if !committed && result != nil && !errors.Is(result, context.Canceled) && recovery == 0 {
			e.recordConn("connect_failed", id, link.Name, result.Error())
		}
	}()
	if err := e.recoverProxy(); err != nil {
		return err
	}
	if externalTUN {
		tunEnabled = false
		systemProxy = false
	}
	if tunEnabled {
		if !tunmode.Elevated() {
			return errors.New("TUN 模式需要管理员权限，请退出客户端后右键选择“以管理员身份运行”")
		}
		if err := tunmode.CheckAssets(tunmode.RuntimeDir()); err != nil {
			return err
		}
		systemProxy = false
	}
	if err := e.connectionStage(ctx, attempt, "verifying_tls"); err != nil {
		return err
	}
	c, err := e.clientConfig(ctx, link)
	if err != nil {
		return err
	}
	if m, err = client.New(c); err != nil {
		return err
	}
	var uplink client.PhysicalUplink
	extTUN := ""
	if !externalTUN {
		uplink = client.DetectPhysicalUplink()
		if uplink.ExternalTUN {
			extTUN = uplink.ExternalTUNName
			if extTUN == "" {
				extTUN = "第三方虚拟网卡"
			}
		}
		if (uplink.ExternalTUN || tunEnabled) && (uplink.IfIndexV4 != 0 || uplink.IfIndexV6 != 0) {
			m.SetUplinkInterface(uplink.IfIndexV4, uplink.IfIndexV6)
		}
	}
	if err = e.connectionStage(ctx, attempt, "authenticating"); err != nil {
		return err
	}
	if err = verifyGateway(ctx, m, extTUN); err != nil {
		return err
	}
	checked := time.Now().Unix()
	if err = e.connectionStage(ctx, attempt, "starting_proxy"); err != nil {
		return err
	}
	p = client.NewProxy(m)
	p.EnableDNSCache()
	p.SetDNSConfig(dnsCfg)
	if !tunEnabled && !externalTUN && uplink.ExternalTUN && (uplink.IfIndexV4 != 0 || uplink.IfIndexV6 != 0) {
		p.SetUplink(uplink.IfIndexV4, uplink.IfIndexV6, nil)
	}
	if tunEnabled || externalTUN {
		p.TUN = true
		p.ExternalTUN = externalTUN
		// Outbound landing is IPv4-only (inbound entry still supports IPv4/IPv6).
		// Suppressing IPv6 egress on TUN immediately blocks AAAA/HTTPS IPv6 DNS
		// and prevents dual-IP / IPv6 leak even against older servers.
		p.TUNIPv6.Store(false)
		if externalTUN {
			p.SetUplink(0, 0, externalDNS)
		}
	}
	router, err := buildRouter(mode, rules, exceptions, presets, p, dnsCfg.Enabled)
	if err != nil {
		return err
	}
	p.SetRouter(router)
	if err = p.Start(); err != nil {
		return fmt.Errorf("本地代理端口被占用，请先退出其他代理软件：%w", err)
	}
	if l, err = diagnostics.New(filepath.Join(e.root, "logs"), diagnostics.Options{}); err != nil {
		return err
	}
	m.SetDiagnostics(l)
	if err = ctx.Err(); err != nil {
		return err
	}
	if systemProxy {
		if err = e.system.Enable(); err != nil {
			return err
		}
		enabled = true
	}
	if tunEnabled {
		if err = e.connectionStage(ctx, attempt, "starting_tun"); err != nil {
			return err
		}
		tun = &tunmode.Manager{}
		if err = tun.Start(ctx, e.statePath("tun-state.json"), e.settings.SOCKS, []string{c.ServerIP}); err != nil {
			return err
		}
		if err = e.system.DisableForTUN(); err != nil {
			return err
		}
		enabled = true
		uplink := tun.Uplink()
		m.SetUplinkInterface(uplink.IfIndexV4, uplink.IfIndexV6)
		p.SetUplink(uplink.IfIndexV4, uplink.IfIndexV6, uplink.DNSServers)
	}
	e.mu.Lock()
	if ctx.Err() != nil || e.stopping > 0 {
		e.mu.Unlock()
		return context.Canceled
	}
	live, stop := context.WithCancel(context.Background())
	e.cancel, e.finish = stop, m.RunDiagnostics(live, 30*time.Second)
	e.logger, e.mux, e.proxy, e.tun = l, m, p, tun
	e.nodeID, e.nodeName = id, link.Name
	e.connectedAt, e.priorTime = time.Now(), time.Now()
	e.priorUp, e.priorDown, e.upRate, e.downRate = 0, 0, 0, 0
	e.stage = "connected"
	e.health = Health{CheckedAt: checked, LastSuccess: checked}
	e.healthDone = e.startHealth(live, m)
	e.connecting, e.connectCancel = false, nil
	committed = true
	e.mu.Unlock()
	m.Prewarm()
	if tun != nil {
		go func() {
			<-tun.Done()
			if tun.NetworkChanged() {
				e.recoverTUN(m)
			} else {
				_ = e.disconnectSession(m)
			}
		}()
	}
	l.Record("client_started", map[string]any{"scope": "client", "client_version": Version, "proxy_mode": mode, "pid": os.Getpid()})
	e.recordConn("connect", id, link.Name, mode)
	return nil
}

func joinLines(v []string) string {
	out := ""
	for _, s := range v {
		out += s + "\n"
	}
	return out
}

func (e *Engine) Disconnect() error {
	e.beginStop()
	e.lifecycle.Lock()
	defer e.endStop()
	return e.disconnectWithTimeout(20 * time.Second)
}

func (e *Engine) beginStop() {
	e.mu.Lock()
	e.stopRecoveryLocked()
	e.stopping++
	if cancel := e.connectCancel; cancel != nil {
		e.stage = "cancelling"
		cancel()
	}
	e.mu.Unlock()
}

func (e *Engine) endStop() { e.mu.Lock(); e.stopping--; e.mu.Unlock(); e.lifecycle.Unlock() }

// A delayed failure may only tear down its original connection.
func (e *Engine) disconnectSession(expected *client.Mux) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	e.mu.Lock()
	current := e.mux == expected
	e.mu.Unlock()
	if !current {
		return nil
	}
	return e.disconnect()
}

// disconnect is called with lifecycle held, never while mu is held.
func (e *Engine) disconnect() error {
	return e.disconnectWithTimeout(20 * time.Second)
}

func (e *Engine) disconnectWithTimeout(tunTimeout time.Duration) error {
	e.mu.Lock()
	m, p, l, cancel, finish, healthDone := e.mux, e.proxy, e.logger, e.cancel, e.finish, e.healthDone
	tun, nodeID, nodeName := e.tun, e.nodeID, e.nodeName
	e.tun, e.mux, e.proxy, e.logger, e.cancel, e.finish, e.healthDone = nil, nil, nil, nil, nil, nil, nil
	e.nodeID, e.nodeName, e.stage = "", "", "disconnected"
	e.mu.Unlock()
	if m == nil {
		if e.shuttingDown.Load() {
			// On process exit when already disconnected, avoid spawning a 30s PowerShell orphan check if no state file exists.
			return e.recoverProxy()
		}
		return e.recoverProxy()
	}
	e.recordConn("disconnect", nodeID, nodeName, "")
	var tunErr error
	if tun != nil {
		tunErr = tun.CloseTimeout(tunTimeout)
	}
	err := errors.Join(tunErr, e.system.Restore())
	e.setProxyError(err)
	if cancel != nil {
		cancel()
	}
	// Close listeners, client sockets and upstream carriers FIRST so any in-flight
	// health probe or diagnostics socket read wakes up immediately instead of blocking.
	if p != nil {
		p.Close()
	} else {
		m.Close()
	}
	if finish != nil {
		finish()
	}
	if healthDone != nil {
		<-healthDone
	}
	m.FinishDiagnostics()
	if l != nil {
		l.Record("client_stopped", map[string]any{"scope": "client", "reason": "requested_shutdown"})
		l.Close()
	}
	return err
}

// Probe measures the time to a verified TLS + ECH response from the server.
func (e *Engine) Probe(id string) (int64, error) {
	e.mu.Lock()
	server := e.findLocked(id)
	tun := e.tun
	e.mu.Unlock()
	if server == nil {
		return 0, errors.New("服务器不存在")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := e.clientConfig(ctx, server.Link)
	if err != nil {
		return 0, err
	}
	m, err := client.New(c)
	if err != nil {
		return 0, err
	}
	defer m.Close()
	if tun != nil {
		uplink := tun.Uplink()
		m.SetUplinkInterface(uplink.IfIndexV4, uplink.IfIndexV6)
	} else if uplink := client.DetectPhysicalUplink(); uplink.ExternalTUN && (uplink.IfIndexV4 != 0 || uplink.IfIndexV6 != 0) {
		m.SetUplinkInterface(uplink.IfIndexV4, uplink.IfIndexV6)
	}
	if m.IsWarp() {
		rtt, err := m.ProbeWarp(ctx)
		if err != nil {
			return 0, errors.New("超时或校验失败")
		}
		return max(1, rtt.Milliseconds()), nil
	}
	if m.IsVLESS() {
		rtt, err := m.ProbeVLESS(ctx)
		if err != nil {
			return 0, errors.New("超时或校验失败")
		}
		return max(1, rtt.Milliseconds()), nil
	}
	started := time.Now()
	r, err := m.PublicGET(ctx)
	if err != nil {
		return 0, errors.New("超时或无法连接")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 || !m.LastECH.Load() {
		return 0, errors.New("握手失败")
	}
	if _, err = io.Copy(io.Discard, io.LimitReader(r.Body, 8192)); err != nil {
		return 0, errors.New("响应中断")
	}
	return max(1, time.Since(started).Milliseconds()), nil
}

type ProbeResult struct {
	ID    string `json:"id"`
	Ms    int64  `json:"ms"`
	Error string `json:"error,omitempty"`
}

func (e *Engine) ProbeAll() []ProbeResult {
	e.mu.Lock()
	ids := make([]string, 0, len(e.servers))
	for _, s := range e.servers {
		ids = append(ids, s.ID)
	}
	e.mu.Unlock()
	results := make([]ProbeResult, len(ids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, id := range ids {
		results[i].ID = id
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms, err := e.Probe(id)
			if err != nil {
				results[i].Error, results[i].Ms = err.Error(), -1
			} else {
				results[i].Ms = ms
			}
		}()
	}
	wg.Wait()
	return results
}
