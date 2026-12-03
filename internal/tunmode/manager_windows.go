//go:build windows

// Package tunmode owns only tunnelX's adapter, routes and DNS policy.
package tunmode

import (
	"bufio"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed watch.ps1
var script string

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
	input   io.WriteCloser
	output  io.ReadCloser
	done    chan struct{}
	err     error
	state   string
	changed bool
	uplink  Uplink
}

// attachKillOnCloseJob binds the PowerShell watcher (and its child tun2socks.exe)
// to a Windows Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so neither child
// can ever remain orphaned in the background if txlite-client.exe exits or crashes.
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

type settings struct {
	State   string
	Runtime string
	SOCKS   string
	Exempt  []string
	Restore bool
}

// bootstrapScript reads the UTF-8 Base64-encoded watch.ps1 from line 1 of stdin
// and executes it with the same StreamReader so subsequent JSON config and EOF
// signals share the stream cleanly without ever hitting Windows' 32 KiB
// CreateProcess command-line length limit.
const bootstrapScript = `[Console]::OutputEncoding=[Text.Encoding]::UTF8;$r=[IO.StreamReader]::new([Console]::OpenStandardInput());$s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($r.ReadLine()));. ([ScriptBlock]::Create($s)) $r`

func encodedBootstrap() string {
	u := utf16.Encode([]rune(bootstrapScript))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func encodedScriptLine() string {
	clean := strings.TrimPrefix(script, "\xef\xbb\xbf")
	return base64.StdEncoding.EncodeToString([]byte(clean)) + "\n"
}

func command() *exec.Cmd {
	return commandContext(context.Background())
}
func commandContext(ctx context.Context) *exec.Cmd {
	c := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedBootstrap())
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c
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
	for _, s := range exempt {
		if _, e = netip.ParseAddr(s); e != nil {
			return errors.New("TUN 出口地址无效")
		}
	}
	if len(exempt) == 0 {
		return errors.New("TUN 缺少节点出口地址")
	}
	c := command()
	input, e := c.StdinPipe()
	if e != nil {
		return e
	}
	out, e := c.StdoutPipe()
	if e != nil {
		return e
	}
	var stderrBuf strings.Builder
	c.Stderr = &limitedWriter{w: &stderrBuf, limit: 4096}
	if e = c.Start(); e != nil {
		return e
	}
	job := attachKillOnCloseJob(c.Process.Pid)
	m.mu.Lock()
	m.cmd = c
	m.job = job
	m.input = input
	m.output = out
	m.done = make(chan struct{})
	m.state = state
	m.uplink = Uplink{}
	m.mu.Unlock()
	if _, e = io.WriteString(input, encodedScriptLine()); e == nil {
		e = json.NewEncoder(input).Encode(settings{State: state, Runtime: dir, SOCKS: net.JoinHostPort(a.String(), p), Exempt: exempt})
	}
	if e != nil {
		input.Close()
		_ = out.Close()
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		c.Process.Kill()
		c.Wait()
		close(m.done)
		return e
	}
	ready := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		reported := false
		var detail string
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(line, "TUN_UPLINK:") {
				var u Uplink
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "TUN_UPLINK:")), &u) == nil {
					m.mu.Lock()
					m.uplink = u
					m.mu.Unlock()
				}
			}
			if line == "TUN_READY" && !reported {
				ready <- nil
				reported = true
			}
			if strings.HasPrefix(line, "TUN_ERROR:") {
				detail = strings.TrimPrefix(line, "TUN_ERROR:")
			}
			if strings.HasPrefix(line, "TUN_NETWORK_CHANGED:") {
				m.mu.Lock()
				m.changed = true
				m.mu.Unlock()
			}
		}
		err := c.Wait()
		if detail != "" {
			err = errors.New(detail)
		} else if err != nil && strings.TrimSpace(stderrBuf.String()) != "" {
			err = fmt.Errorf("TUN 异常：%s", strings.TrimSpace(stderrBuf.String()))
		}
		m.mu.Lock()
		m.err = err
		m.mu.Unlock()
		if !reported {
			if err == nil {
				err = errors.New("TUN 未能启动")
			}
			ready <- err
		}
		close(m.done)
	}()
	select {
	case e := <-ready:
		if e != nil {
			m.Close()
		}
		return e
	case <-ctx.Done():
		m.Close()
		return ctx.Err()
	case <-time.After(45 * time.Second):
		m.Close()
		return errors.New("TUN 启动超时，请检查管理员权限与虚拟网卡")
	}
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

func (m *Manager) Done() <-chan struct{} { return m.done }
func (m *Manager) NetworkChanged() bool  { m.mu.Lock(); defer m.mu.Unlock(); return m.changed }
func (m *Manager) Uplink() Uplink {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uplink
	u.DNSServers = append([]string(nil), u.DNSServers...)
	return u
}
func FlushDNS(ctx context.Context) error {
	c := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "ipconfig.exe"), "/flushdns")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}
func (m *Manager) Close() error { return m.CloseTimeout(20 * time.Second) }
func (m *Manager) CloseTimeout(timeout time.Duration) error {
	m.mu.Lock()
	input, output, job, done, c, state := m.input, m.output, m.job, m.done, m.cmd, m.state
	m.input, m.output, m.job = nil, nil, 0
	m.mu.Unlock()
	if done == nil {
		return nil
	}
	if input != nil {
		input.Close()
	}
	select {
	case <-done:
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
	case <-time.After(timeout):
		if job != 0 {
			// Closing the Job Object atomically terminates powershell.exe and tun2socks.exe.
			_ = windows.CloseHandle(job)
		}
		if c != nil && c.Process != nil {
			_ = c.Process.Kill()
		}
		if output != nil {
			_ = output.Close()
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := commandContext(ctx)
	b, _ := json.Marshal(settings{State: state, Runtime: RuntimeDir(), Restore: true})
	c.Stdin = strings.NewReader(encodedScriptLine() + string(b) + "\n")
	c.WaitDelay = 5 * time.Second
	out, e := c.Output()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "TUN_ERROR:") {
			return errors.New(strings.TrimPrefix(line, "TUN_ERROR:"))
		}
	}
	if e != nil {
		return errors.New("TUN 网络恢复未完成，请以管理员权限重试")
	}
	return nil
}
