//go:build windows

package systemproxy

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const regPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type Value struct {
	Present bool   `json:"present"`
	String  string `json:"string,omitempty"`
	Number  uint32 `json:"number,omitempty"`
}
type Snapshot struct {
	Values         map[string]Value `json:"values"`
	OurProxy       string           `json:"our_proxy,omitempty"`
	DisabledForTUN bool             `json:"disabled_for_tun,omitempty"`
}
type Manager struct {
	Path  string
	Proxy string
	// KeyPath is used by registry-isolation tests; empty selects Windows Internet Settings.
	KeyPath string
	mu      sync.Mutex
}

func (m *Manager) keyPath() string {
	if m.KeyPath != "" {
		return m.KeyPath
	}
	return regPath
}
func (m *Manager) Enable() (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, e := os.Stat(m.Path); e == nil {
		return errors.New("saved proxy state exists; restore it before enabling again")
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, m.keyPath(), registry.QUERY_VALUE|registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	s := Snapshot{Values: map[string]Value{}, OurProxy: m.Proxy}
	n, _, e := k.GetIntegerValue("ProxyEnable")
	s.Values["ProxyEnable"] = Value{Present: e == nil, Number: uint32(n)}
	for _, name := range []string{"ProxyServer", "ProxyOverride", "AutoConfigURL"} {
		v, _, e := k.GetStringValue(name)
		s.Values[name] = Value{Present: e == nil, String: v}
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(m.Path), 0700); e != nil {
		return e
	}
	if e = os.WriteFile(m.Path, b, 0600); e != nil {
		return e
	}
	defer func() {
		if err != nil {
			if restoreErr := restoreValues(k, s); restoreErr == nil {
				os.Remove(m.Path)
			}
		}
	}()
	if e = k.SetStringValue("ProxyServer", m.Proxy); e != nil {
		return e
	}
	if e = k.SetStringValue("ProxyOverride", "localhost;*.localhost;127.*;0.0.0.0;::1;[::1];169.254.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;*.local;<local>"); e != nil {
		return e
	}
	if e = k.DeleteValue("AutoConfigURL"); e != nil && e != registry.ErrNotExist {
		return e
	}
	if e = k.SetDWordValue("ProxyEnable", 1); e != nil {
		return e
	}
	if m.KeyPath == "" {
		refresh()
	}
	return nil
}

// DisableForTUN temporarily suspends any active Windows system proxy or PAC
// script while TUN mode is running so browsers do not send HTTP/HTTPS traffic
// to a stale or conflicting loopback proxy and bypass the Wintun adapter.
// Calling Restore puts the original settings back cleanly on disconnect.
func (m *Manager) DisableForTUN() (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, e := os.Stat(m.Path); e == nil {
		return errors.New("saved proxy state exists; restore it before disabling for TUN")
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, m.keyPath(), registry.QUERY_VALUE|registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	s := Snapshot{Values: map[string]Value{}, DisabledForTUN: true}
	n, _, e := k.GetIntegerValue("ProxyEnable")
	s.Values["ProxyEnable"] = Value{Present: e == nil, Number: uint32(n)}
	for _, name := range []string{"ProxyServer", "ProxyOverride", "AutoConfigURL"} {
		v, _, e := k.GetStringValue(name)
		s.Values[name] = Value{Present: e == nil, String: v}
	}
	proxyOn := s.Values["ProxyEnable"].Present && s.Values["ProxyEnable"].Number != 0
	pacOn := s.Values["AutoConfigURL"].Present && s.Values["AutoConfigURL"].String != ""
	if !proxyOn && !pacOn {
		return nil
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(m.Path), 0700); e != nil {
		return e
	}
	if e = os.WriteFile(m.Path, b, 0600); e != nil {
		return e
	}
	defer func() {
		if err != nil {
			if restoreErr := restoreValues(k, s); restoreErr == nil {
				os.Remove(m.Path)
			}
		}
	}()
	if e = k.SetDWordValue("ProxyEnable", 0); e != nil {
		return e
	}
	if e = k.DeleteValue("AutoConfigURL"); e != nil && e != registry.ErrNotExist {
		return e
	}
	if m.KeyPath == "" {
		refresh()
	}
	return nil
}

func (m *Manager) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restore(false)
}

// RestoreOrphan reserves the saved loopback endpoint before restoring it, so a
// different live txlite instance keeps its proxy during our startup.
func (m *Manager) RestoreOrphan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restore(true)
}

// RecoverOrphan is the explicit recovery from the settings page; it behaves
// like RestoreOrphan and never blocks.
func (m *Manager) RecoverOrphan() error { return m.RestoreOrphan() }

// restore puts back the settings saved by Enable. When another program has
// replaced the system proxy since, that program owns it now: its settings are
// left untouched and only our stale snapshot is dropped, so other proxy tools
// are never overwritten and connecting is never blocked.
func (m *Manager) restore(orphanOnly bool) error {
	b, e := os.ReadFile(m.Path)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var s Snapshot
	if e = json.Unmarshal(b, &s); e != nil {
		// An unreadable snapshot cannot be restored; keeping it would block every connect.
		return os.Remove(m.Path)
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, m.keyPath(), registry.QUERY_VALUE|registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	if s.DisabledForTUN {
		enabled, _, e1 := k.GetIntegerValue("ProxyEnable")
		pac, _, e2 := k.GetStringValue("AutoConfigURL")
		stillDisabled := (e1 == registry.ErrNotExist || (e1 == nil && enabled == 0)) && (e2 == registry.ErrNotExist || (e2 == nil && pac == ""))
		if !stillDisabled {
			return os.Remove(m.Path)
		}
		if e = restoreValues(k, s); e != nil {
			return e
		}
		if m.KeyPath == "" {
			refresh()
		}
		return os.Remove(m.Path)
	}
	current, _, e := k.GetStringValue("ProxyServer")
	if e != nil || current != s.OurProxy {
		return os.Remove(m.Path)
	}
	if orphanOnly {
		host, port, err := net.SplitHostPort(s.OurProxy)
		p, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || p < 1 || p > 65535 || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return os.Remove(m.Path)
		}
		listener, err := net.Listen("tcp", s.OurProxy)
		if err != nil {
			return errors.New("本地代理端口 " + s.OurProxy + " 正被其他程序占用，请先退出占用它的程序再连接")
		}
		defer listener.Close()
	}
	if e = restoreValues(k, s); e != nil {
		return e
	}
	if m.KeyPath == "" {
		refresh()
	}
	return os.Remove(m.Path)
}
func restoreValues(k registry.Key, s Snapshot) error {
	var e error
	for name, v := range s.Values {
		if !v.Present {
			e = k.DeleteValue(name)
			if e == registry.ErrNotExist {
				e = nil
			}
		} else if name == "ProxyEnable" {
			e = k.SetDWordValue(name, v.Number)
		} else {
			e = k.SetStringValue(name, v.String)
		}
		if e != nil {
			return e
		}
	}
	return nil
}
func (m *Manager) readSnapshotLocked() (Snapshot, bool) {
	b, e := os.ReadFile(m.Path)
	if e != nil {
		return Snapshot{}, false
	}
	var s Snapshot
	if json.Unmarshal(b, &s) != nil {
		return Snapshot{}, false
	}
	return s, true
}

func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.readSnapshotLocked()
	return ok && !s.DisabledForTUN
}

// Taken reports that our proxy is saved as set but another program has since
// replaced or switched off the Windows proxy (or re-enabled one during TUN).
func (m *Manager) Taken() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.readSnapshotLocked()
	if !ok {
		return false
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, m.keyPath(), registry.QUERY_VALUE)
	if e != nil {
		return false
	}
	defer k.Close()
	if s.DisabledForTUN {
		enabled, _, e1 := k.GetIntegerValue("ProxyEnable")
		pac, _, e2 := k.GetStringValue("AutoConfigURL")
		return (e1 == nil && enabled != 0) || (e2 == nil && pac != "")
	}
	server, _, e1 := k.GetStringValue("ProxyServer")
	enabled, _, e2 := k.GetIntegerValue("ProxyEnable")
	return e1 != nil || e2 != nil || server != m.Proxy || enabled != 1
}

// ActiveExternalProxy returns the active Windows system proxy or PAC URL if one
// is currently enabled in Internet Settings, or "" if system proxy is off.
func (m *Manager) ActiveExternalProxy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, e := registry.OpenKey(registry.CURRENT_USER, m.keyPath(), registry.QUERY_VALUE)
	if e != nil {
		return ""
	}
	defer k.Close()
	if enabled, _, e1 := k.GetIntegerValue("ProxyEnable"); e1 == nil && enabled != 0 {
		if server, _, e2 := k.GetStringValue("ProxyServer"); e2 == nil && server != "" {
			return server
		}
		return "已开启"
	}
	if pac, _, e2 := k.GetStringValue("AutoConfigURL"); e2 == nil && pac != "" {
		return pac
	}
	return ""
}
// refresh notifies WinINet of registry proxy changes with a bounded wait.
// InternetSetOptionW internally broadcasts WM_SETTINGCHANGE synchronously across
// top-level windows; if any window in the session is unresponsive (or our own UI
// loop is shutting down), waiting unboundedly can freeze process exit forever.
func refresh() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		p := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
		p.Call(0, 39, 0, 0)
		p.Call(0, 37, 0, 0)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
	}
}
func OpenBrowser(url string) error {
	u, e := windows.UTF16PtrFromString(url)
	if e != nil {
		return e
	}
	op, _ := windows.UTF16PtrFromString("open")
	return windows.ShellExecute(0, op, u, nil, nil, windows.SW_SHOWNORMAL)
}
func ShowError(message string) {
	m, _ := windows.UTF16PtrFromString(message)
	t, _ := windows.UTF16PtrFromString("txlite")
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptrPointer(m), uintptrPointer(t), 0x10)
	runtime.KeepAlive(m)
	runtime.KeepAlive(t)
}
