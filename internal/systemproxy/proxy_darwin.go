//go:build darwin

package systemproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type darwinServiceSnapshot struct {
	HTTP   darwinProxyEndpoint `json:"http"`
	HTTPS  darwinProxyEndpoint `json:"https"`
	SOCKS  darwinProxyEndpoint `json:"socks"`
	Auto   darwinAutoProxy     `json:"auto"`
	Bypass []string            `json:"bypass,omitempty"`
}

type darwinSnapshot struct {
	Services       map[string]darwinServiceSnapshot `json:"services"`
	OurProxy       string                           `json:"our_proxy,omitempty"`
	DisabledForTUN bool                             `json:"disabled_for_tun,omitempty"`
}

type Manager struct {
	Path    string
	Proxy   string
	KeyPath string // 仅测试占位，macOS 不使用注册表路径
	mu      sync.Mutex
}

var darwinBypassDomains = []string{
	"localhost",
	"127.0.0.1",
	"::1",
	"169.254.0.0/16",
	"192.168.0.0/16",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"*.local",
}

func runDarwinCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func runNetworksetup(args ...string) (string, error) {
	return runDarwinCmd(4*time.Second, "networksetup", args...)
}

func listAllServices() ([]string, error) {
	out, err := runNetworksetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return parseNetworkServices(out), nil
}

func activeServices() ([]string, error) {
	all, err := listAllServices()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("未检测到可用的 macOS 网络服务")
	}

	selected := make([]string, 0, len(all))
	seen := make(map[string]struct{}, len(all))
	add := func(svc string) {
		if svc == "" {
			return
		}
		if _, dup := seen[svc]; dup {
			return
		}
		seen[svc] = struct{}{}
		selected = append(selected, svc)
	}

	if routeOut, rerr := runDarwinCmd(2*time.Second, "route", "-n", "get", "default"); rerr == nil {
		if iface := parseDefaultInterface(routeOut); iface != "" {
			if hwOut, herr := runNetworksetup("-listallhardwareports"); herr == nil {
				defSvc := parseHardwarePortService(hwOut, iface)
				for _, s := range all {
					if strings.EqualFold(s, defSvc) {
						add(s)
					}
				}
			}
		}
	}

	for _, svc := range all {
		lower := strings.ToLower(svc)
		if strings.Contains(lower, "bluetooth") || strings.Contains(lower, "bridge") {
			continue
		}
		if infoOut, ierr := runNetworksetup("-getinfo", svc); ierr == nil && parseServiceHasIP(infoOut) {
			add(svc)
		}
	}

	if len(selected) == 0 {
		for _, svc := range all {
			if strings.EqualFold(svc, "Wi-Fi") {
				add(svc)
			}
		}
	}
	if len(selected) == 0 {
		add(all[0])
	}
	return selected, nil
}

func captureServiceSnapshot(svc string) (darwinServiceSnapshot, error) {
	var snap darwinServiceSnapshot
	if out, err := runNetworksetup("-getwebproxy", svc); err == nil {
		snap.HTTP = parseProxyState(out)
	} else {
		return snap, err
	}
	if out, err := runNetworksetup("-getsecurewebproxy", svc); err == nil {
		snap.HTTPS = parseProxyState(out)
	} else {
		return snap, err
	}
	if out, err := runNetworksetup("-getsocksfirewallproxy", svc); err == nil {
		snap.SOCKS = parseProxyState(out)
	}
	if out, err := runNetworksetup("-getautoproxyurl", svc); err == nil {
		snap.Auto = parseAutoProxyState(out)
	}
	if out, err := runNetworksetup("-getproxybypassdomains", svc); err == nil {
		snap.Bypass = parseBypassDomains(out)
	}
	return snap, nil
}

func restoreEndpoint(setCmd, stateCmd, svc string, ep darwinProxyEndpoint) error {
	if ep.Server != "" && ep.Port > 0 {
		if _, err := runNetworksetup(setCmd, svc, ep.Server, strconv.Itoa(ep.Port)); err != nil {
			return err
		}
	}
	state := "off"
	if ep.Enabled && ep.Server != "" && ep.Port > 0 {
		state = "on"
	}
	_, err := runNetworksetup(stateCmd, svc, state)
	return err
}

func restoreServiceSnapshot(svc string, snap darwinServiceSnapshot) error {
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	record(restoreEndpoint("-setwebproxy", "-setwebproxystate", svc, snap.HTTP))
	record(restoreEndpoint("-setsecurewebproxy", "-setsecurewebproxystate", svc, snap.HTTPS))
	if snap.SOCKS.Server != "" && snap.SOCKS.Port > 0 {
		_ = restoreEndpoint("-setsocksfirewallproxy", "-setsocksfirewallproxystate", svc, snap.SOCKS)
	} else {
		_, _ = runNetworksetup("-setsocksfirewallproxystate", svc, "off")
	}
	if snap.Auto.URL != "" {
		_, _ = runNetworksetup("-setautoproxyurl", svc, snap.Auto.URL)
	}
	autoState := "off"
	if snap.Auto.Enabled && snap.Auto.URL != "" {
		autoState = "on"
	}
	_, _ = runNetworksetup("-setautoproxystate", svc, autoState)
	if len(snap.Bypass) > 0 {
		args := append([]string{"-setproxybypassdomains", svc}, snap.Bypass...)
		_, _ = runNetworksetup(args...)
	} else {
		_, _ = runNetworksetup("-setproxybypassdomains", svc, "Empty")
	}
	return firstErr
}

func (m *Manager) Enable() (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, e := os.Stat(m.Path); e == nil {
		return errors.New("已存在未恢复的系统代理状态，请先恢复后再连接")
	}
	host, portStr, e := net.SplitHostPort(m.Proxy)
	if e != nil || host == "" {
		return errors.New("本地代理监听地址无效")
	}
	portNum, pe := strconv.Atoi(portStr)
	if pe != nil || portNum < 1 || portNum > 65535 {
		return errors.New("本地代理端口无效")
	}

	svcs, e := activeServices()
	if e != nil {
		return e
	}
	snap := darwinSnapshot{
		Services: make(map[string]darwinServiceSnapshot, len(svcs)),
		OurProxy: m.Proxy,
	}
	for _, svc := range svcs {
		ss, cerr := captureServiceSnapshot(svc)
		if cerr != nil {
			return cerr
		}
		snap.Services[svc] = ss
	}
	b, e := json.Marshal(snap)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(m.Path), 0o700); e != nil {
		return e
	}
	if e = os.WriteFile(m.Path, b, 0o600); e != nil {
		return e
	}
	defer func() {
		if err != nil {
			for svc, ss := range snap.Services {
				_ = restoreServiceSnapshot(svc, ss)
			}
			_ = os.Remove(m.Path)
		}
	}()

	for _, svc := range svcs {
		if _, err = runNetworksetup("-setwebproxy", svc, host, portStr); err != nil {
			return err
		}
		if _, err = runNetworksetup("-setwebproxystate", svc, "on"); err != nil {
			return err
		}
		if _, err = runNetworksetup("-setsecurewebproxy", svc, host, portStr); err != nil {
			return err
		}
		if _, err = runNetworksetup("-setsecurewebproxystate", svc, "on"); err != nil {
			return err
		}
		_, _ = runNetworksetup("-setsocksfirewallproxystate", svc, "off")
		_, _ = runNetworksetup("-setautoproxystate", svc, "off")
		bypassArgs := append([]string{"-setproxybypassdomains", svc}, darwinBypassDomains...)
		if _, err = runNetworksetup(bypassArgs...); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) DisableForTUN() error {
	return nil
}

func (m *Manager) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restore(false)
}

func (m *Manager) RestoreOrphan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restore(true)
}

func (m *Manager) RecoverOrphan() error {
	return m.RestoreOrphan()
}

func (m *Manager) restore(orphanOnly bool) error {
	b, e := os.ReadFile(m.Path)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var snap darwinSnapshot
	if json.Unmarshal(b, &snap) != nil || len(snap.Services) == 0 {
		return os.Remove(m.Path)
	}

	// 检查是否仍由本程序占用；若已被其他代理覆盖，仅清除过期快照避免破坏第三方设置
	stillOwned := false
	for svc := range snap.Services {
		out, gerr := runNetworksetup("-getwebproxy", svc)
		if gerr != nil {
			continue
		}
		ep := parseProxyState(out)
		if ep.Enabled && ep.Addr() == snap.OurProxy {
			stillOwned = true
			break
		}
	}
	if !stillOwned {
		return os.Remove(m.Path)
	}

	if orphanOnly {
		host, port, err := net.SplitHostPort(snap.OurProxy)
		p, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || p < 1 || p > 65535 || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return os.Remove(m.Path)
		}
		ln, lerr := net.Listen("tcp", snap.OurProxy)
		if lerr != nil {
			return errors.New("本地代理端口 " + snap.OurProxy + " 正被其他程序占用，请先退出占用它的程序再连接")
		}
		_ = ln.Close()
	}

	var restoreErr error
	for svc, ss := range snap.Services {
		if rerr := restoreServiceSnapshot(svc, ss); rerr != nil && restoreErr == nil {
			restoreErr = rerr
		}
	}
	if restoreErr != nil {
		return restoreErr
	}
	return os.Remove(m.Path)
}

func (m *Manager) readSnapshotLocked() (darwinSnapshot, bool) {
	b, e := os.ReadFile(m.Path)
	if e != nil {
		return darwinSnapshot{}, false
	}
	var s darwinSnapshot
	if json.Unmarshal(b, &s) != nil {
		return darwinSnapshot{}, false
	}
	return s, true
}

func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.readSnapshotLocked()
	return ok && !s.DisabledForTUN
}

func (m *Manager) Taken() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.readSnapshotLocked()
	if !ok || len(s.Services) == 0 {
		return false
	}
	for svc := range s.Services {
		webOut, werr := runNetworksetup("-getwebproxy", svc)
		secOut, serr := runNetworksetup("-getsecurewebproxy", svc)
		if werr != nil || serr != nil {
			return false
		}
		web := parseProxyState(webOut)
		sec := parseProxyState(secOut)
		if !web.Enabled || web.Addr() != m.Proxy || !sec.Enabled || sec.Addr() != m.Proxy {
			return true
		}
	}
	return false
}

func (m *Manager) ActiveExternalProxy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	svcs, err := activeServices()
	if err != nil {
		return ""
	}
	for _, svc := range svcs {
		if out, err := runNetworksetup("-getwebproxy", svc); err == nil {
			ep := parseProxyState(out)
			if ep.Enabled {
				if addr := ep.Addr(); addr != "" {
					return addr
				}
				return "已开启"
			}
		}
		if out, err := runNetworksetup("-getsecurewebproxy", svc); err == nil {
			ep := parseProxyState(out)
			if ep.Enabled {
				if addr := ep.Addr(); addr != "" {
					return addr
				}
				return "已开启"
			}
		}
		if out, err := runNetworksetup("-getautoproxyurl", svc); err == nil {
			ap := parseAutoProxyState(out)
			if ap.Enabled && ap.URL != "" {
				return ap.URL
			}
		}
	}
	return ""
}

func OpenBrowser(url string) error {
	return exec.Command("open", url).Start()
}

func ShowError(message string) {
	script := `on run argv
display alert "txlite" message (item 1 of argv) as critical
end run`
	_ = exec.Command("osascript", "-e", script, message).Run()
}
