// Package app is the Windows client engine: imported servers, the local
// proxy, system proxy and TUN. There are no accounts; a share link is enough.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/674542449/tunnelx-lite/internal/client"
	"github.com/674542449/tunnelx-lite/internal/diagnostics"
	"github.com/674542449/tunnelx-lite/internal/fsutil"
	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/systemproxy"
	"github.com/674542449/tunnelx-lite/internal/tunmode"
)

const Version = "v0.9.7"

type Settings struct {
	SOCKS string `json:"socks_listen"`
	HTTP  string `json:"http_listen"`
	Web   string `json:"web_listen"`
}

type Preferences struct {
	SelectedID      string   `json:"selected_id"`
	ProxyMode       string   `json:"proxy_mode"`
	TUNEnabled      bool     `json:"tun_enabled,omitempty"`
	DirectDomains   []string `json:"direct_domains"`
	DirectPresets   []string `json:"direct_presets,omitempty"`   // 可选开启的内置直连规则包，如 ["netease", "tencent", "alibaba"]
	DirectProcesses []string `json:"direct_processes,omitempty"` // 指定直连进程及子进程规则（进程名/完整路径/目录）
	Transport       string   `json:"transport,omitempty"`        // "tcp" (direct TLS 1.3 + Vision)
	CloseAction     string   `json:"close_action,omitempty"`     // 连接中点右上角关闭行为：""("ask")、"tray"(最小化到托盘) 或 "quit"(断开并退出)
	AutoStart       bool     `json:"auto_start,omitempty"`       // 开机自动启动（Windows）
	AutoConnect     bool     `json:"auto_connect,omitempty"`     // 启动后自动连接上次节点
	StartMinimized  bool     `json:"start_minimized,omitempty"`  // 启动后自动最小化到托盘
	// DNSOverride enables encrypted split-horizon DNS (default true when nil):
	// domestic CN domains use encrypted DoH (default AliDNS + DNSPod), while
	// overseas/unknown domains resolve through the encrypted proxy tunnel.
	DNSOverride *bool    `json:"dns_override,omitempty"`
	DomesticDNS []string `json:"domestic_dns,omitempty"`
	RemoteDNS   []string `json:"remote_dns,omitempty"`
}

func (p Preferences) dnsConfig() client.DNSConfig {
	enabled := p.DNSOverride == nil || *p.DNSOverride
	return client.DNSConfig{
		Enabled:  enabled,
		Domestic: append([]string(nil), p.DomesticDNS...),
		Remote:   append([]string(nil), p.RemoteDNS...),
	}
}

// ValidTransport accepts only direct TLS 1.3 + Vision ("tcp").
func ValidTransport(t string) bool { return t == "" || t == "tcp" }

func (p Preferences) transport() string { return "tcp" }

type Health struct {
	CheckedAt           int64       `json:"checked_at"`
	LastSuccess         int64       `json:"last_success"`
	ConsecutiveFailures int         `json:"consecutive_failures"`
	ErrorKind           string      `json:"error_kind"`
	Gateway             HealthLayer `json:"gateway"`
	DNS                 HealthLayer `json:"dns"`
	Egress              HealthLayer `json:"egress"`
}

type HealthLayer struct {
	CheckedAt   int64  `json:"checked_at"`
	LastSuccess int64  `json:"last_success"`
	Failures    int    `json:"consecutive_failures"`
	ErrorKind   string `json:"error_kind"`
}

type chanMutex chan struct{}

func newChanMutex() chanMutex { return make(chan struct{}, 1) }

func (m chanMutex) Lock() { m <- struct{}{} }

func (m chanMutex) TryLock() bool {
	select {
	case m <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m chanMutex) LockTimeout(d time.Duration) bool {
	if m.TryLock() {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case m <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (m chanMutex) Unlock() { <-m }

type Engine struct {
	// lifecycle serializes changes to the live proxy; network waits never hold mu.
	lifecycle                            chanMutex
	mu                                   sync.Mutex
	root                                 string
	settings                             Settings
	preferences                          Preferences
	servers                              []Server
	deviceID                             string
	mux                                  *client.Mux
	proxy                                *client.Proxy
	system                               *systemproxy.Manager
	cancel                               context.CancelFunc
	finish                               func()
	healthDone                           <-chan struct{}
	logger                               *diagnostics.Logger
	connectCancel                        context.CancelFunc
	connectID                            uint64
	connecting                           bool
	stopping                             int
	stage                                string
	health                               Health
	healthInterval                       time.Duration
	healthTimeout                        time.Duration
	nodeID, nodeName                     string
	chainIDs, chainNames                 []string
	connectedAt, priorTime               time.Time
	priorUp, priorDown, upRate, downRate int64
	proxyRecoveryError, startupWarning   string
	tun                                  *tunmode.Manager
	rules                                *routing.Rules
	ruleInfo                             map[string]any
	tunInfo                              map[string]any
	rulesUpdate                          sync.Mutex
	recoveryCancel                       context.CancelFunc
	recoveryContext                      context.Context
	recoveryEpoch                        uint64
	recovering                           bool
	recoveryAttempt                      int
	connLogs                             []ConnLog
	extTUNCheckedAt                      time.Time
	extTUNConflict                       string
	shuttingDown                         atomic.Bool
	shutdownOnce                         sync.Once
	shutdownErr                          error
}

func (e *Engine) statePath(name string) string { return filepath.Join(e.root, "state", name) }

func New(root string, settings Settings) (*Engine, error) {
	if settings.SOCKS == "" {
		settings.SOCKS = "127.0.0.1:1080"
	}
	if settings.HTTP == "" {
		settings.HTTP = "127.0.0.1:8088"
	}
	if settings.Web == "" {
		settings.Web = "127.0.0.1:9080"
	}
	e := &Engine{lifecycle: newChanMutex(), root: root, settings: settings, preferences: Preferences{ProxyMode: routing.Bypass}, stage: "disconnected", healthInterval: 30 * time.Second, healthTimeout: 5 * time.Second}
	var err error
	e.rules, e.ruleInfo, err = routing.Load(e.statePath("routing-rules.json"))
	if err != nil {
		return nil, err
	}
	e.tunInfo = tunmode.Availability()
	if err = e.loadServers(); err != nil {
		e.startupWarning = "无法读取本地保存的服务器列表（可能来自其他设备或系统账户），请重新导入分享链接。"
	}
	if b, err := os.ReadFile(e.statePath("preferences.json")); err == nil {
		p := e.preferences
		if json.Unmarshal(b, &p) == nil && routing.ValidMode(p.ProxyMode) {
			// Migrate legacy proxy_mode="tun" to orthogonal TUNEnabled + Global mode.
			if p.ProxyMode == routing.TUN {
				p.TUNEnabled = true
				p.ProxyMode = routing.Global
			}
			// Migrate removed QUIC/auto/h2 preferences cleanly to direct TCP + Vision.
			if p.Transport != "tcp" {
				p.Transport = "tcp"
			}
			if norm, nerr := routing.NormalizeDirectPresets(p.DirectPresets); nerr == nil {
				p.DirectPresets = norm
			} else {
				p.DirectPresets = nil
			}
			p.CloseAction = normalizeCloseAction(p.CloseAction)
			e.preferences = p
		} else {
			e.startupWarning += " 本机偏好无法读取，已使用默认设置。"
		}
	}
	if b, err := os.ReadFile(e.statePath("device-id")); err == nil && len(b) == 32 {
		e.deviceID = string(b)
	} else {
		id := make([]byte, 16)
		if _, err = rand.Read(id); err != nil {
			return nil, err
		}
		e.deviceID = hex.EncodeToString(id)
		_ = fsutil.WriteFile(e.statePath("device-id"), []byte(e.deviceID))
	}
	e.system = &systemproxy.Manager{Path: e.statePath("system-proxy.json"), Proxy: settings.HTTP}
	return e, nil
}

func (e *Engine) savePreferencesLocked(p Preferences) error {
	b, _ := json.MarshalIndent(p, "", "  ")
	if err := fsutil.WriteFile(e.statePath("preferences.json"), b); err != nil {
		return err
	}
	e.preferences = p
	return nil
}

func (e *Engine) SavePreferences(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if id != "" && e.findLocked(id) == nil {
		return errors.New("服务器不存在")
	}
	p := e.preferences
	p.SelectedID = id
	return e.savePreferencesLocked(p)
}

func (e *Engine) Settings() Settings { e.mu.Lock(); defer e.mu.Unlock(); return e.settings }

func (e *Engine) externalTUNConflict() string {
	e.mu.Lock()
	if !e.extTUNCheckedAt.IsZero() && time.Since(e.extTUNCheckedAt) < 8*time.Second {
		cached := e.extTUNConflict
		e.mu.Unlock()
		return cached
	}
	e.mu.Unlock()

	uplink := client.DetectPhysicalUplink()
	conflict := ""
	if uplink.ExternalTUN {
		conflict = uplink.ExternalTUNName
		if conflict == "" {
			conflict = "第三方虚拟网卡"
		}
	}

	e.mu.Lock()
	e.extTUNCheckedAt = time.Now()
	e.extTUNConflict = conflict
	e.mu.Unlock()
	return conflict
}

func (e *Engine) Status() map[string]any {
	extTunConflict := e.externalTUNConflict()
	e.mu.Lock()
	defer e.mu.Unlock()
	state := "disconnected"
	if e.connecting || e.recovering {
		state = "connecting"
	} else if e.mux != nil {
		state = "connected"
		if e.health.ConsecutiveFailures > 0 {
			state = "degraded"
		}
	}
	systemProxyTaken := e.system.Taken()
	tunProxyConflict := ""
	if e.proxy != nil && e.proxy.TUN {
		tunProxyConflict = e.system.ActiveExternalProxy()
		if tunProxyConflict != "" {
			systemProxyTaken = true
		}
	}
	s := map[string]any{"version": Version, "connected": e.mux != nil, "connection_state": state, "connection_stage": e.stage, "health": e.health, "preferences": e.preferences, "startup_warning": e.startupWarning, "node_name": e.nodeName, "node_id": e.nodeID, "chain_names": append([]string(nil), e.chainNames...), "system_proxy": e.system.Enabled(), "system_proxy_taken": systemProxyTaken, "tun_proxy_conflict": tunProxyConflict, "socks": e.settings.SOCKS, "http": e.settings.HTTP, "logs": filepath.Join(e.root, "logs"), "proxy_recovery_error": e.proxyRecoveryError, "server_count": len(e.servers)}
	s["routing_rules"] = e.ruleInfo
	s["direct_presets"] = append([]string(nil), e.preferences.DirectPresets...)
	s["direct_processes"] = append([]string(nil), e.preferences.DirectProcesses...)
	s["external_tun_conflict"] = extTunConflict
	s["available_direct_presets"] = routing.BuiltinDirectPresets()
	s["close_action"] = e.closeActionLocked()
	s["auto_start"] = e.preferences.AutoStart
	s["auto_connect"] = e.preferences.AutoConnect
	s["start_minimized"] = e.preferences.StartMinimized
	s["transport_preference"] = e.preferences.transport()
	s["tun_enabled"] = e.preferences.TUNEnabled
	s["tun_active"] = e.proxy != nil && e.proxy.TUN
	dnsCfg := e.preferences.dnsConfig()
	s["dns_override"] = dnsCfg.Enabled
	s["domestic_dns"] = dnsCfg.Domestic
	s["remote_dns"] = dnsCfg.Remote
	s["default_domestic_dns"] = client.DefaultDomesticDNS
	s["default_remote_dns"] = client.DefaultRemoteDNS
	s["recovering"] = e.recovering
	s["recovery_attempt"] = e.recoveryAttempt
	s["tun"] = e.tunInfo
	if e.proxy != nil && e.proxy.TUN {
		info := map[string]any{}
		for k, v := range e.tunInfo {
			info[k] = v
		}
		info["ipv6_available"] = e.proxy.TUNIPv6.Load()
		s["tun"] = info
	}
	if e.mux != nil {
		up, down := e.mux.Stats.Uploaded.Load(), e.mux.Stats.Downloaded.Load()
		if seconds := time.Since(e.priorTime).Seconds(); seconds >= .8 {
			e.upRate = max(0, int64(float64(up-e.priorUp)/seconds))
			e.downRate = max(0, int64(float64(down-e.priorDown)/seconds))
			e.priorUp, e.priorDown, e.priorTime = up, down, time.Now()
		}
		s["upload"], s["download"] = up, down
		s["upload_rate"], s["download_rate"] = e.upRate, e.downRate
		s["active"] = e.mux.Stats.Active.Load()
		s["connected_at"] = e.connectedAt.Unix()
		s["transport"] = e.mux.ActiveTransport()
		s["udp_supported"] = e.mux.SupportsUDP()
		s["logging"] = e.mux.LoggingStatus()
	}
	return s
}

type ConnLog struct {
	Time     string `json:"time"`
	Event    string `json:"event"`
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	Detail   string `json:"detail,omitempty"`
}

func (e *Engine) recordConn(event, id, name, detail string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.connLogs = append(e.connLogs, ConnLog{Time: time.Now().UTC().Format(time.RFC3339), Event: event, NodeID: id, NodeName: name, Detail: detail})
	if len(e.connLogs) > 200 {
		e.connLogs = append([]ConnLog(nil), e.connLogs[len(e.connLogs)-200:]...)
	}
}

func (e *Engine) ConnLogs() []ConnLog {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]ConnLog(nil), e.connLogs...)
}

func normalizeCloseAction(action string) string {
	switch action {
	case "tray", "quit":
		return action
	default:
		return ""
	}
}

func (e *Engine) closeActionLocked() string {
	if a := normalizeCloseAction(e.preferences.CloseAction); a != "" {
		return a
	}
	return "ask"
}

// CloseAction 返回连接状态下点击窗口右上角关闭按钮的用户偏好（"ask"、"tray" 或 "quit"）。
func (e *Engine) CloseAction() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeActionLocked()
}

// SaveCloseAction 保存连接状态下点击窗口右上角关闭按钮的行为偏好。
func (e *Engine) SaveCloseAction(action string) error {
	switch action {
	case "", "ask", "tray", "quit":
	default:
		return errors.New("关闭窗口行为设置无效")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.preferences
	p.CloseAction = normalizeCloseAction(action)
	return e.savePreferencesLocked(p)
}

// TraySnapshot 是托盘菜单与状态图标使用的轻量内存快照，不触发任何系统网卡遍历或 I/O。
type TraySnapshot struct {
	State        string
	Stage        string
	NodeID       string
	NodeName     string
	SelectedID   string
	SelectedName string
	ProxyMode    string
	TUNActive    bool
	ServerCount  int
}

// TraySnapshot 返回当前连接状态与分流模式的轻量快照，供系统托盘高频同步使用。
func (e *Engine) TraySnapshot() TraySnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := "disconnected"
	if e.connecting || e.recovering {
		state = "connecting"
	} else if e.mux != nil {
		state = "connected"
		if e.health.ConsecutiveFailures > 0 {
			state = "degraded"
		}
	}
	mode := e.preferences.ProxyMode
	if mode != routing.Global {
		mode = routing.Bypass
	}
	selID := e.preferences.SelectedID
	selName := ""
	if selID != "" {
		if s := e.findLocked(selID); s != nil {
			selName = s.Link.Name
		}
	}
	if selName == "" && len(e.servers) > 0 {
		selID = e.servers[0].ID
		selName = e.servers[0].Link.Name
	}
	return TraySnapshot{
		State:        state,
		Stage:        e.stage,
		NodeID:       e.nodeID,
		NodeName:     e.nodeName,
		SelectedID:   selID,
		SelectedName: selName,
		ProxyMode:    mode,
		TUNActive:    e.proxy != nil && e.proxy.TUN,
		ServerCount:  len(e.servers),
	}
}

func (e *Engine) AutoStart() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.preferences.AutoStart
}

func (e *Engine) SaveAutoStart(enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.preferences
	p.AutoStart = enabled
	return e.savePreferencesLocked(p)
}

func (e *Engine) AutoConnect() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.preferences.AutoConnect
}

func (e *Engine) SaveAutoConnect(enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.preferences
	p.AutoConnect = enabled
	return e.savePreferencesLocked(p)
}

func (e *Engine) StartMinimized() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.preferences.StartMinimized
}

func (e *Engine) SaveStartMinimized(enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.preferences
	p.StartMinimized = enabled
	return e.savePreferencesLocked(p)
}

func (e *Engine) SelectedID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.preferences.SelectedID != "" && e.findLocked(e.preferences.SelectedID) != nil {
		return e.preferences.SelectedID
	}
	return ""
}

func (e *Engine) TUNEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.preferences.TUNEnabled
}

// SetStartupWarning 设置或追加启动提示横幅文本（如普通权限自动连接跳过 TUN 时的说明）。
func (e *Engine) SetStartupWarning(msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.startupWarning = msg
}

// Shutdown 在桌面进程退出时幂等、有界地断开代理并恢复系统代理与 TUN 路由，防止重复调用或卡留后台。
func (e *Engine) Shutdown() error {
	e.shuttingDown.Store(true)
	e.shutdownOnce.Do(func() {
		e.beginStop()
		e.lifecycle.Lock()
		defer e.endStop()
		e.shutdownErr = e.disconnectWithTimeout(5 * time.Second)
	})
	return e.shutdownErr
}

func (e *Engine) Close() error { return e.Shutdown() }

// SaveTransport chooses the TCP transport mode ("tcp" or "h2"); it applies to
// the next connection.
func (e *Engine) SaveTransport(t string) error {
	if t == "" || !ValidTransport(t) {
		return errors.New("传输方式无效")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mux != nil || e.connecting || e.recovering || e.stopping > 0 {
		return errors.New("请先断开连接，再修改传输方式")
	}
	p := e.preferences
	p.Transport = t
	return e.savePreferencesLocked(p)
}

// ReleaseSystemProxy hands the Windows proxy back at once, for when the
// session ends and there is no time for an orderly disconnect.
func (e *Engine) ReleaseSystemProxy() error {
	err := e.system.Restore()
	e.setProxyError(err)
	return err
}

// ReleaseNetwork restores both the Windows system proxy and any active TUN
// adapter/NRPT DNS rules quickly when the Windows session is ending.
func (e *Engine) ReleaseNetwork() error {
	e.mu.Lock()
	tun := e.tun
	e.mu.Unlock()
	var tunErr error
	if tun != nil {
		tunErr = tun.CloseTimeout(4 * time.Second)
	}
	err := errors.Join(tunErr, e.system.Restore())
	e.setProxyError(err)
	return err
}
