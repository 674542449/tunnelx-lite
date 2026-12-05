//go:build windows

// Package tunmode owns only tunnelX's adapter, routes and DNS policy.
package tunmode

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed assets.json
var assetManifest []byte

type Uplink struct {
	IfIndexV4  uint32   `json:"if_v4"`
	IfIndexV6  uint32   `json:"if_v6"`
	DNSServers []string `json:"dns"`
}

type Manager struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	job     windows.Handle
	stopCh  chan struct{}
	done    chan struct{}
	err     error
	state   string
	changed bool
	uplink  Uplink

	// 供自动化测试注入，不暴露给外部包
	testCapturePrefixes []string
	testSkipDNS         bool
	testSignatureFn     func() (string, error)
}

// attachKillOnCloseJob 将 tun2socks.exe 绑定到带有 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// 标志的 Windows Job Object，保证即使主进程异常退出也不会残留后台子进程。
func attachKillOnCloseJob(pid int) windows.Handle {
	if pid <= 0 {
		return 0
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil || job == 0 {
		return 0
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	err = windows.AssignProcessToJobObject(job, proc)
	_ = windows.CloseHandle(proc)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	return job
}

func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func RuntimeDir() string {
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), "runtime")
}

func CheckAssets(dir string) error {
	var expected map[string]string
	if json.Unmarshal(assetManifest, &expected) != nil || len(expected) != 2 {
		return errors.New("TUN 组件清单无效")
	}
	for name, digest := range expected {
		if name != "tun2socks.exe" && name != "wintun.dll" {
			return errors.New("TUN 组件清单无效")
		}
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return errors.New("缺少 TUN 组件，请完整解压客户端安装包")
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != digest {
			return errors.New("TUN 组件校验失败，请重新下载完整安装包")
		}
	}
	return nil
}

func Availability() map[string]any {
	e := CheckAssets(RuntimeDir())
	v := map[string]any{"supported": true, "elevated": Elevated(), "assets_ready": e == nil}
	if e != nil {
		v["error"] = e.Error()
	}
	return v
}

type limitedWriter struct {
	w     *strings.Builder
	limit int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if rem := l.limit - l.w.Len(); rem > 0 {
		if len(p) > rem {
			l.w.Write(p[:rem])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

func (m *Manager) Start(ctx context.Context, state, socks string, exempt []string) error {
	if !Elevated() {
		return errors.New("TUN 需要管理员权限。请退出客户端，右键选择“以管理员身份运行”，再连接。")
	}
	dir := RuntimeDir()
	if e := CheckAssets(dir); e != nil {
		return e
	}
	h, p, e := net.SplitHostPort(socks)
	if e != nil {
		return e
	}
	a, e := netip.ParseAddr(h)
	if e != nil || !a.IsLoopback() {
		return errors.New("TUN SOCKS 地址必须是本机回环地址")
	}
	if _, e = net.LookupPort("tcp", p); e != nil {
		return e
	}
	if len(exempt) == 0 {
		return errors.New("TUN 缺少节点出口地址")
	}
	uniqueExempt := make([]string, 0, len(exempt))
	seenExempt := make(map[string]struct{}, len(exempt))
	for _, s := range exempt {
		addr, parseErr := netip.ParseAddr(s)
		if parseErr != nil {
			return errors.New("TUN 出口地址无效")
		}
		norm := addr.Unmap().String()
		if _, dup := seenExempt[norm]; !dup {
			seenExempt[norm] = struct{}{}
			uniqueExempt = append(uniqueExempt, norm)
		}
	}

	if _, statErr := os.Stat(state); statErr == nil {
		return errors.New("存在未恢复的 TUN 状态，请先恢复网络")
	}

	// 在安装任何接管路由之前完成物理上行网卡与豁免路由快照
	snap, exemptRoutes, err := resolveUplinkWithRetry(ctx, uniqueExempt)
	if err != nil {
		return err
	}

	alias, guid, err := newTUNIdentity()
	if err != nil {
		return err
	}
	saved := savedState{
		Alias:  alias,
		GUID:   guid,
		Routes: []savedRoute{},
	}
	if err := saveStateFile(state, saved); err != nil {
		return err
	}

	// 启动失败或中途取消时的确定性回滚
	startedWatcher := false
	var child *exec.Cmd
	var job windows.Handle
	var stderrBuf strings.Builder
	cleanupOnAbort := func() {
		if startedWatcher {
			return
		}
		if child != nil && child.Process != nil {
			_ = terminateProcessByPID(child.Process.Pid)
		}
		if job != 0 {
			_ = windows.CloseHandle(job)
			job = 0
		}
		_ = restoreStateFile(state, dir)
	}
	defer cleanupOnAbort()

	exePath := filepath.Join(dir, "tun2socks.exe")
	deviceArg := fmt.Sprintf("tun://%s?guid=%s", alias, guid)
	proxyArg := fmt.Sprintf("socks5://%s", net.JoinHostPort(a.String(), p))
	child = exec.Command(
		exePath,
		"--device", deviceArg,
		"--proxy", proxyArg,
		"--mtu", "1500",
		"--tcp-sndbuf", "4m",
		"--tcp-rcvbuf", "4m",
		"--tcp-auto-tuning",
		"--loglevel", "error",
	)
	child.Dir = dir
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	child.Stderr = &limitedWriter{w: &stderrBuf, limit: 4096}
	if err := child.Start(); err != nil {
		return err
	}
	job = attachKillOnCloseJob(child.Process.Pid)

	childWaitCh := make(chan error, 1)
	go func() {
		childWaitCh <- child.Wait()
	}()

	ticks, _, _ := processStartTicks(child.Process.Pid)
	saved.ChildPID = child.Process.Pid
	saved.ChildStart = ticks
	if err := saveStateFile(state, saved); err != nil {
		return err
	}

	adapterRow, err := waitTUNAdapterOrChildExit(ctx, alias, guid, 15*time.Second, childWaitCh, &stderrBuf)
	if err != nil {
		return err
	}
	if err := configureTUNInterfaceAndRoutes(ctx, state, &saved, adapterRow, snap, exemptRoutes, m.testCapturePrefixes, m.testSkipDNS); err != nil {
		return err
	}

	baselineSig := snap.Signature
	if m.testSignatureFn != nil {
		if s, sErr := m.testSignatureFn(); sErr == nil {
			baselineSig = s
		}
	}

	stopCh := make(chan struct{})
	done := make(chan struct{})
	sigFn := m.testSignatureFn
	if sigFn == nil {
		sigFn = currentUplinkSignature
	}

	m.mu.Lock()
	m.cmd = child
	m.job = job
	m.stopCh = stopCh
	m.done = done
	m.state = state
	m.err = nil
	m.changed = false
	m.uplink = Uplink{
		IfIndexV4:  snap.IfIndexV4,
		IfIndexV6:  snap.IfIndexV6,
		DNSServers: append([]string(nil), snap.DNSServers...),
	}
	m.mu.Unlock()

	startedWatcher = true
	go m.watchLoop(state, dir, child, job, childWaitCh, stopCh, done, baselineSig, sigFn, &stderrBuf)
	return nil
}

func resolveUplinkWithRetry(ctx context.Context, exempt []string) (uplinkSnapshot, []savedRoute, error) {
	firstAddr, _ := netip.ParseAddr(exempt[0])
	firstPhysical := firstAddr.IsValid() && !firstAddr.IsLoopback() && !firstAddr.IsLinkLocalUnicast() && !firstAddr.IsUnspecified()

	var lastSnap uplinkSnapshot
	var lastRoutes []savedRoute
	for attempt := 0; attempt < 12; attempt++ {
		snap, routes, sawStale := snapshotUplinkAndExempt(exempt)
		needRetry := sawStale
		if !needRetry && firstPhysical {
			if firstAddr.Is4() && snap.IfIndexV4 == 0 {
				needRetry = true
			} else if firstAddr.Is6() && snap.IfIndexV6 == 0 {
				needRetry = true
			}
		}
		if !needRetry {
			return snap, routes, nil
		}
		lastSnap = snap
		lastRoutes = routes
		if attempt == 11 {
			if sawStale {
				return uplinkSnapshot{}, nil, errors.New("无法确定原有节点出口路由")
			}
			return lastSnap, lastRoutes, nil
		}
		select {
		case <-ctx.Done():
			return uplinkSnapshot{}, nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return lastSnap, lastRoutes, nil
}

func waitTUNAdapterOrChildExit(ctx context.Context, alias, guid string, timeout time.Duration, childWaitCh <-chan error, stderrBuf *strings.Builder) (windows.MibIfRow2, error) {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case waitErr := <-childWaitCh:
			msg := strings.TrimSpace(stderrBuf.String())
			if msg != "" {
				return windows.MibIfRow2{}, fmt.Errorf("TUN 网络栈未能启动：%s", msg)
			}
			if waitErr != nil {
				return windows.MibIfRow2{}, fmt.Errorf("TUN 网络栈未能启动：%w", waitErr)
			}
			return windows.MibIfRow2{}, errors.New("TUN 网络栈未能启动，请检查组件或管理员权限")
		default:
		}

		if row, ok, err := findTUNAdapter(alias, guid); err == nil && ok {
			if normalizeGUIDString(row.InterfaceGuid) == trimGUIDBraces(guid) {
				return row, nil
			}
		}
		if time.Now().After(deadline) {
			return windows.MibIfRow2{}, errors.New("TUN 虚拟网卡未就绪")
		}
		select {
		case <-ctx.Done():
			return windows.MibIfRow2{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func configureTUNInterfaceAndRoutes(
	ctx context.Context,
	statePath string,
	saved *savedState,
	adapter windows.MibIfRow2,
	snap uplinkSnapshot,
	exemptRoutes []savedRoute,
	customCapture []string,
	skipDNS bool,
) error {
	luid := adapter.InterfaceLuid
	ifIndex := adapter.InterfaceIndex

	var ipv4Err error
	for attempt := 0; attempt < 10; attempt++ {
		ipv4Err = setAdapterMetricAndMTU(luid, windows.AF_INET, tunDefaultMetric, tunDefaultMTU)
		if ipv4Err == nil {
			if err := addUnicastIP(luid, tunIPv4Addr, tunIPv4PrefixLen); err == nil {
				break
			} else {
				ipv4Err = fmt.Errorf("配置 TUN IPv4 地址失败: %w", err)
			}
		} else {
			ipv4Err = fmt.Errorf("配置 TUN IPv4 接口参数失败: %w", ipv4Err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if ipv4Err != nil {
		return ipv4Err
	}

	ipv6Enabled := false
	for attempt := 0; attempt < 15; attempt++ {
		errMetric := setAdapterMetricAndMTU(luid, windows.AF_INET6, tunDefaultMetric, tunDefaultMTU)
		if errMetric == nil {
			if errIP := addUnicastIP(luid, tunIPv6Addr, tunIPv6PrefixLen); errIP == nil {
				ipv6Enabled = true
				break
			}
		}
		if snap.IfIndexV6 == 0 && attempt >= 2 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	if err := waitPreferredIP(ctx, ifIndex, tunIPv4Addr, 3*time.Second); err != nil {
		return errors.New("TUN 虚拟网卡地址未就绪")
	}
	if ipv6Enabled {
		if err := waitPreferredIP(ctx, ifIndex, tunIPv6Addr, 2*time.Second); err != nil {
			if snap.IfIndexV6 > 0 {
				return errors.New("TUN IPv6 虚拟网卡地址未就绪（已阻止 IPv6 泄露，请重试）")
			}
			ipv6Enabled = false
		}
	} else if snap.IfIndexV6 > 0 {
		return errors.New("TUN IPv6 接管未就绪（已阻止 IPv6 泄露，请重试）")
	}

	for _, r := range exemptRoutes {
		saved.Routes = append(saved.Routes, r)
		if err := saveStateFile(statePath, *saved); err != nil {
			return err
		}
		if err := addRouteOnIfIndex(r.Index, r.Prefix, r.NextHop, r.Metric); err != nil {
			return fmt.Errorf("写入出口豁免路由 %s 失败: %w", r.Prefix, err)
		}
	}

	captures := customCapture
	if len(captures) == 0 {
		captures = []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
	}
	for _, prefix := range captures {
		if strings.Contains(prefix, ":") && !ipv6Enabled {
			continue
		}
		if err := addRoute(luid, prefix, "", tunDefaultMetric); err != nil {
			return fmt.Errorf("写入 TUN 路由 %s 失败: %w", prefix, err)
		}
	}

	if !skipDNS {
		if err := setInterfaceDNS(adapter.InterfaceGuid, false, tunDNSv4CSV); err != nil {
			return fmt.Errorf("配置 TUN IPv4 DNS 失败: %w", err)
		}
		if ipv6Enabled {
			_ = setInterfaceDNS(adapter.InterfaceGuid, true, tunDNSv6CSV)
		}
		if nrptKey, err := addNRPTRule(saved.Alias, []string{"."}, []string{"1.1.1.1", "8.8.8.8"}); err == nil {
			saved.NRPTKey = nrptKey
			_ = saveStateFile(statePath, *saved)
		} else {
			return fmt.Errorf("写入 NRPT DNS 接管策略失败: %w", err)
		}
		_ = flushDNSNative()
	}

	return nil
}

func (m *Manager) watchLoop(
	statePath, runtimeDir string,
	child *exec.Cmd,
	job windows.Handle,
	childWaitCh <-chan error,
	stopCh <-chan struct{},
	done chan struct{},
	baselineSig string,
	sigFn func() (string, error),
	stderrBuf *strings.Builder,
) {
	defer close(done)

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	lastTick := time.Now()
	lastPoll := lastTick
	changedCount := 0
	var watchErr error

loop:
	for {
		select {
		case <-stopCh:
			break loop
		case waitErr := <-childWaitCh:
			msg := strings.TrimSpace(stderrBuf.String())
			if msg != "" {
				watchErr = fmt.Errorf("TUN 异常：%s", msg)
			} else if waitErr != nil {
				watchErr = errors.New("TUN 网络栈意外退出")
			} else {
				watchErr = errors.New("TUN 网络栈意外退出")
			}
			break loop
		case now := <-ticker.C:
			if now.Sub(lastTick) > 25*time.Second {
				m.mu.Lock()
				m.changed = true
				m.mu.Unlock()
				break loop
			}
			lastTick = now
			if now.Sub(lastPoll) >= 3*time.Second {
				lastPoll = now
				if sig, sErr := sigFn(); sErr == nil {
					if sig != baselineSig {
						changedCount++
					} else {
						changedCount = 0
					}
					if changedCount >= 2 {
						m.mu.Lock()
						m.changed = true
						m.mu.Unlock()
						break loop
					}
				}
			}
		}
	}

	if child != nil && child.Process != nil {
		_ = terminateProcessByPID(child.Process.Pid)
		select {
		case <-childWaitCh:
		case <-time.After(2 * time.Second):
		}
	}
	if recErr := restoreStateFile(statePath, runtimeDir); recErr != nil && watchErr == nil {
		watchErr = recErr
	}
	if job != 0 {
		_ = windows.CloseHandle(job)
	}

	m.mu.Lock()
	m.err = watchErr
	m.mu.Unlock()
}

func (m *Manager) Done() <-chan struct{} { return m.done }

func (m *Manager) NetworkChanged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

func (m *Manager) Uplink() Uplink {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uplink
	u.DNSServers = append([]string(nil), u.DNSServers...)
	return u
}

func FlushDNS(ctx context.Context) error {
	if err := flushDNSNative(); err == nil {
		return nil
	}
	c := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "ipconfig.exe"), "/flushdns")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}

func (m *Manager) Close() error { return m.CloseTimeout(20 * time.Second) }

func (m *Manager) CloseTimeout(timeout time.Duration) error {
	m.mu.Lock()
	stopCh, job, done, c, state := m.stopCh, m.job, m.done, m.cmd, m.state
	m.stopCh, m.job, m.cmd = nil, 0, nil
	m.mu.Unlock()
	if done == nil {
		return nil
	}
	if stopCh != nil {
		close(stopCh)
	}
	select {
	case <-done:
	case <-time.After(timeout):
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		if c != nil && c.Process != nil {
			_ = c.Process.Kill()
		}
		return fmt.Errorf("TUN 清理超时，请以管理员权限使用“恢复网络”：%s", filepath.Base(state))
	}
	m.mu.Lock()
	err := m.err
	m.mu.Unlock()
	if err != nil {
		if recErr := Recover(state); recErr != nil {
			return errors.Join(err, recErr)
		}
	}
	return nil
}

func Recover(state string) error {
	if _, e := os.Stat(state); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if !Elevated() {
		return errors.New("发现未清理的 TUN 状态，请以管理员权限启动后恢复网络")
	}
	return restoreStateFile(state, RuntimeDir())
}
