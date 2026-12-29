//go:build windows

package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	autoStartRegPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	autoStartValueName = "txlite"
)

var (
	autostartShell32 = windows.NewLazySystemDLL("shell32.dll")
	pShellExecuteW   = autostartShell32.NewProc("ShellExecuteW")
)

func autoStartSupported() bool { return true }

func buildAutoStartCommand(exePath string) string {
	return fmt.Sprintf(`"%s" -autostart`, exePath)
}

func setAutoStartRegistry(enabled bool, exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		return errors.New("无法确定程序路径")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, autoStartRegPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("无法写入开机自启注册表：%w", err)
	}
	defer k.Close()

	if !enabled {
		err = k.DeleteValue(autoStartValueName)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("取消开机自启失败：%w", err)
		}
		return nil
	}
	if err := k.SetStringValue(autoStartValueName, buildAutoStartCommand(exePath)); err != nil {
		return fmt.Errorf("保存开机自启失败：%w", err)
	}
	return nil
}

// syncAutoStartRegistry 在启动时确保注册表中的自启路径与当前程序位置一致（方便便携版移动文件夹后依然有效）。
func syncAutoStartRegistry(prefEnabled bool, exePath string) bool {
	if !prefEnabled || strings.TrimSpace(exePath) == "" {
		return false
	}
	want := buildAutoStartCommand(exePath)
	k, err := registry.OpenKey(registry.CURRENT_USER, autoStartRegPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return prefEnabled
	}
	defer k.Close()
	cur, _, err := k.GetStringValue(autoStartValueName)
	if err != nil || cur != want {
		_ = k.SetStringValue(autoStartValueName, want)
	}
	return true
}

func joinWindowsCmdArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return strings.Join(quoted, " ")
}

// relaunchElevated 通过 Windows ShellExecuteW("runas") 触发 UAC 提权并拉起新实例。
// 若用户取消 UAC 弹窗，返回明确错误且不退出当前实例。
func relaunchElevated(exePath string, args []string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	paramsStr := joinWindowsCmdArgs(args)
	var params *uint16
	if paramsStr != "" {
		params, err = windows.UTF16PtrFromString(paramsStr)
		if err != nil {
			return err
		}
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	const swShowNormal = 1
	ret, _, callErr := pShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(dir)),
		swShowNormal,
	)
	if ret <= 32 {
		if ret == 5 || errors.Is(callErr, windows.ERROR_CANCELLED) {
			return errors.New("已取消管理员权限授权")
		}
		return fmt.Errorf("无法以管理员身份重启（代码 %d），请手动退出后右键选择「以管理员身份运行」", ret)
	}
	return nil
}

// waitForProcessExit 等待前一个非提权实例完全退出并释放单实例互斥锁，防止新实例被误判重复启动。
func waitForProcessExit(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 5000
	}
	_, _ = windows.WaitForSingleObject(h, ms)
}
