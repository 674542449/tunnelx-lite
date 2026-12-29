//go:build windows || darwin

package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	rt "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/674542449/tunnelx-lite/internal/app"
	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/fsutil"
	"github.com/674542449/tunnelx-lite/internal/processowner"
	"github.com/674542449/tunnelx-lite/internal/systemproxy"
	"github.com/674542449/tunnelx-lite/internal/tunmode"
)

//go:embed ui/*
var assets embed.FS

type App struct {
	engine             *app.Engine
	ctx                context.Context
	dataDir            string
	exePath            string
	stateDirArg        string
	startHidden        bool
	forceAutoConnect   bool
	tray               *trayHandle
	quitting           atomic.Bool
	allowClose         atomic.Bool
	closePromptPending atomic.Bool
	windowHidden       atomic.Bool
}

type ImportResult struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
}

type RemoveBatchResult struct {
	Removed int `json:"removed"`
	Skipped int `json:"skipped"`
}

func (a *App) refreshTray() {
	if a.tray != nil {
		a.tray.Refresh()
	}
}

func (a *App) showWindow() {
	a.windowHidden.Store(false)
	if a.ctx == nil {
		return
	}
	rt.WindowUnminimise(a.ctx)
	rt.WindowShow(a.ctx)
	rt.EventsEmit(a.ctx, "txlite:window-shown")
}

func (a *App) Status() map[string]any {
	s := a.engine.Status()
	s["data_directory"] = a.dataDir
	s["platform"] = runtime.GOOS
	s["arch"] = runtime.GOARCH
	s["auto_start_supported"] = autoStartSupported()
	s["window_hidden"] = a.windowHidden.Load()
	if a.closePromptPending.Swap(false) {
		s["close_prompt_pending"] = true
	}
	return s
}
func (a *App) Servers() []app.ServerView { return a.engine.Servers() }
func (a *App) Import(text string) (ImportResult, error) {
	added, updated, err := a.engine.Import(text)
	a.refreshTray()
	return ImportResult{added, updated}, err
}
func (a *App) ImportClipboard() (ImportResult, error) {
	text, err := rt.ClipboardGetText(a.ctx)
	if err != nil {
		return ImportResult{}, errors.New("无法读取剪贴板")
	}
	return a.Import(text)
}
func (a *App) CopyShareLink(id string) error {
	link, err := a.engine.ShareLink(id)
	if err != nil {
		return err
	}
	return rt.ClipboardSetText(a.ctx, link)
}
func (a *App) Rename(id, name string) error {
	err := a.engine.Rename(id, name)
	a.refreshTray()
	return err
}
func (a *App) Remove(id string) error {
	err := a.engine.Remove(id)
	a.refreshTray()
	return err
}
func (a *App) RemoveBatch(ids []string) (RemoveBatchResult, error) {
	removed, skipped, err := a.engine.RemoveBatch(ids)
	a.refreshTray()
	return RemoveBatchResult{Removed: removed, Skipped: skipped}, err
}
func (a *App) SetDialerProxy(id, dialerID string) error {
	return a.engine.SetDialerProxy(id, dialerID)
}

// Connect always sets the Windows system proxy (except in TUN mode);
// Disconnect restores it. There is no separate switch.
func (a *App) Connect(id string) error {
	defer a.refreshTray()
	return a.engine.Connect(id, true)
}
func (a *App) Disconnect() error {
	defer a.refreshTray()
	return a.engine.Disconnect()
}
func (a *App) CancelConnect() error {
	defer a.refreshTray()
	return a.engine.CancelConnect()
}
func (a *App) Probe(id string) (int64, error)  { return a.engine.Probe(id) }
func (a *App) ProbeAll() []app.ProbeResult     { return a.engine.ProbeAll() }
func (a *App) CheckSites() app.SiteCheckReport { return a.engine.CheckSites() }
func (a *App) CheckDomain(domain string) (app.SiteCheckItem, error) {
	return a.engine.CheckDomain(domain)
}
func (a *App) SavePreferences(id string) error {
	err := a.engine.SavePreferences(id)
	a.refreshTray()
	return err
}
func (a *App) SaveProxyMode(mode, exceptions string) error {
	err := a.engine.SaveProxyMode(mode, exceptions)
	a.refreshTray()
	return err
}
func (a *App) SaveDirectPresets(presets []string) error {
	return a.engine.SaveDirectPresets(presets)
}
func (a *App) SaveDirectProcesses(raw string) ([]string, error) {
	return a.engine.SaveDirectProcesses(raw)
}
func (a *App) ListRunningProcesses() []processowner.ProcessInfo {
	return a.engine.ListRunningProcesses()
}
func (a *App) BrowseProcessExe() (string, error) {
	if a.ctx == nil {
		return "", errors.New("窗口尚未就绪")
	}
	return browseProcessExe(a.ctx)
}
func (a *App) SaveCloseAction(action string) error {
	return a.engine.SaveCloseAction(action)
}
func (a *App) SaveTUN(enabled bool) error {
	err := a.engine.SaveTUN(enabled)
	a.refreshTray()
	return err
}
func (a *App) SwitchTUN(enabled bool) error {
	defer a.refreshTray()
	return a.engine.SwitchTUN(enabled)
}
func (a *App) SaveAutoStart(enabled bool) error {
	if !autoStartSupported() {
		return errors.New("当前系统暂不支持开机自启开关")
	}
	if err := setAutoStartRegistry(enabled, a.exePath); err != nil {
		return err
	}
	return a.engine.SaveAutoStart(enabled)
}
func (a *App) SaveAutoConnect(enabled bool) error {
	return a.engine.SaveAutoConnect(enabled)
}
func (a *App) SaveStartMinimized(enabled bool) error {
	return a.engine.SaveStartMinimized(enabled)
}

// RelaunchAsAdmin 请求 Windows UAC 以管理员身份重新启动客户端；
// 先发起 UAC 提权，若用户取消授权则当前连接与程序均不受影响；授权通过后再有序退出当前实例。
func (a *App) RelaunchAsAdmin(enableTUN, autoConnect bool) error {
	if runtime.GOOS != "windows" {
		return errors.New("当前系统不支持以管理员身份重启")
	}
	if a.exePath == "" {
		return errors.New("无法确定程序路径")
	}
	args := []string{"-wait-pid", strconv.Itoa(os.Getpid())}
	if a.stateDirArg != "" {
		args = append(args, "-state-dir", a.stateDirArg)
	}
	if enableTUN {
		args = append(args, "-enable-tun")
	}
	if autoConnect {
		args = append(args, "-auto-connect")
	}
	if err := relaunchElevated(a.exePath, args); err != nil {
		return err
	}
	go func() { _ = a.Quit() }()
	return nil
}

func (a *App) SaveDNS(enabled bool, domestic, remote string) error {
	return a.engine.SaveDNS(enabled, domestic, remote)
}
func (a *App) UpdateRoutingRules() error    { return a.engine.UpdateRoutingRules() }
func (a *App) SaveTransport(t string) error { return a.engine.SaveTransport(t) }
func (a *App) RecoverProxy() error          { return a.engine.RecoverProxy() }
func (a *App) ConnLogs() []app.ConnLog      { return a.engine.ConnLogs() }
func (a *App) OpenLogs() error {
	return openLogsDir(a.dataDir)
}
func (a *App) ExportDiagnostics() (string, error) {
	path, err := rt.SaveFileDialog(a.ctx, rt.SaveDialogOptions{Title: "导出脱敏诊断报告", DefaultFilename: "txlite-diagnostics-" + time.Now().Format("20060102-150405") + ".txt", Filters: []rt.FileFilter{{DisplayName: "文本文件 (*.txt)", Pattern: "*.txt"}}, CanCreateDirectories: true})
	if err != nil || path == "" {
		return "", err
	}
	report, err := a.engine.DiagnosticsReport()
	if err != nil {
		return "", err
	}
	if err = fsutil.WriteFile(path, []byte(report)); err != nil {
		return "", fmt.Errorf("诊断报告保存失败，请选择其他位置")
	}
	return path, nil
}
func (a *App) SetTheme(theme string) error {
	if a.ctx == nil {
		return errors.New("窗口尚未就绪")
	}
	switch theme {
	case "light":
		rt.WindowSetLightTheme(a.ctx)
	case "dark":
		rt.WindowSetDarkTheme(a.ctx)
	case "system":
		rt.WindowSetSystemDefaultTheme(a.ctx)
	default:
		return errors.New("不支持的颜色主题")
	}
	return nil
}
func (a *App) Minimize() {
	a.rememberWindow()
	a.windowHidden.Store(true)
	if a.ctx != nil {
		rt.EventsEmit(a.ctx, "txlite:window-hidden")
		rt.WindowHide(a.ctx)
	}
}

func (a *App) Quit() error {
	if !a.quitting.CompareAndSwap(false, true) {
		return nil
	}
	if !a.windowHidden.Load() {
		a.rememberWindow()
	}
	if a.ctx != nil {
		rt.WindowHide(a.ctx)
	}
	if a.tray != nil {
		a.tray.Close()
	}
	// 硬超时看门狗：即使系统底层驱动、WMI 或 WebView2 拆卸异常挂起，也绝不允许进程残留后台。
	go func() {
		time.Sleep(6 * time.Second)
		_ = a.engine.ReleaseNetwork()
		os.Exit(0)
	}()
	go func() {
		_ = a.engine.Shutdown()
		a.allowClose.Store(true)
		if a.ctx != nil {
			rt.Quit(a.ctx)
		}
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

func (a *App) onBeforeClose(ctx context.Context) bool {
	if a.allowClose.Load() {
		return false
	}
	if a.quitting.Load() {
		return true
	}
	snap := a.engine.TraySnapshot()
	active := snap.State == "connected" || snap.State == "degraded" || snap.State == "connecting"
	if !active {
		_ = a.Quit()
		return true
	}
	switch a.engine.CloseAction() {
	case "tray":
		a.Minimize()
		return true
	case "quit":
		_ = a.Quit()
		return true
	default:
		a.closePromptPending.Store(true)
		a.showWindow()
		rt.EventsEmit(ctx, "txlite:confirm-close")
		return true
	}
}

func (a *App) toggleConnection() {
	snap := a.engine.TraySnapshot()
	switch snap.State {
	case "connected", "degraded":
		_ = a.Disconnect()
		return
	case "connecting":
		_ = a.CancelConnect()
		return
	}
	if snap.SelectedID == "" {
		a.showWindow()
		return
	}
	if a.Connect(snap.SelectedID) != nil {
		a.showWindow()
	}
}

func (a *App) switchModeFromTray(mode string) {
	if err := a.engine.SwitchProxyMode(mode); err != nil {
		a.showWindow()
		return
	}
	a.refreshTray()
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if a.startHidden {
		a.windowHidden.Store(true)
	} else if loadWindowState(a.dataDir).Maximised {
		rt.WindowMaximise(ctx)
	}
	a.engine.RestoreProxyAtStartup()
	// Shutting down or signing out while connected must not leave Windows
	// pointing at a proxy or TUN NRPT DNS rule that is about to disappear.
	watchSessionEnd(func() { _ = a.engine.ReleaseNetwork() })
	a.tray = startTray(ctx, trayCallbacks{
		Snapshot: a.engine.TraySnapshot,
		OnShow:   a.showWindow,
		OnToggle: a.toggleConnection,
		OnMode:   a.switchModeFromTray,
		OnQuit:   func() { _ = a.Quit() },
	})

	// 轻量托盘状态同步：纯内存读取，不触发网卡遍历，及时反映健康检查与断线重连变化。
	go func() {
		ticker := time.NewTicker(1500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if a.quitting.Load() {
					return
				}
				a.refreshTray()
			}
		}
	}()

	// 启动后自动连接（来自偏好开关或提权重启传递的 -auto-connect）
	if a.forceAutoConnect || a.engine.AutoConnect() {
		go a.runStartupAutoConnect()
	}
}

func (a *App) runStartupAutoConnect() {
	selectedID := a.engine.SelectedID()
	if selectedID == "" {
		return
	}
	if a.engine.TUNEnabled() && !tunmode.Elevated() {
		a.engine.SetStartupWarning("已开启 TUN 虚拟网卡，但当前为普通权限无法自动连接 TUN；可点击左下角 TUN 开关「以管理员身份重启」或先关闭 TUN。")
		a.refreshTray()
		return
	}
	if err := a.Connect(selectedID); err != nil && !a.quitting.Load() {
		a.engine.SetStartupWarning("启动自动连接失败：" + err.Error())
		a.refreshTray()
	}
}

func run() error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("无法确定程序所在位置")
	}
	stateDir := flag.String("state-dir", "", "independent data directory")
	_ = flag.Bool("autostart", false, "launched on Windows login")
	enableTUN := flag.Bool("enable-tun", false, "enable TUN mode before connecting")
	autoConnect := flag.Bool("auto-connect", false, "connect selected server immediately after startup")
	waitPID := flag.Int("wait-pid", 0, "wait for previous process PID to exit before acquiring single-instance lock")
	flag.Parse()

	if *waitPID > 0 {
		waitForProcessExit(*waitPID, 10*time.Second)
	}

	dir, err := dataDirectory(filepath.Dir(exe), *stateDir)
	if err != nil {
		return err
	}
	var settings app.Settings
	if err = config.Read(filepath.Join(dir, "settings.json"), &settings); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("settings.json 无法读取：%w", err)
	}
	engine, err := app.New(dir, settings)
	if err != nil {
		return err
	}
	defer engine.Shutdown()

	if *enableTUN {
		_ = engine.SaveTUN(true)
	}
	if autoStartSupported() {
		syncAutoStartRegistry(engine.AutoStart(), exe)
	}

	startHidden := engine.StartMinimized() && !*autoConnect && !*enableTUN && *waitPID == 0
	a := &App{
		engine:           engine,
		dataDir:          dir,
		exePath:          exe,
		stateDirArg:      *stateDir,
		startHidden:      startHidden,
		forceAutoConnect: *autoConnect,
	}
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		return err
	}
	geometry := loadWindowState(dir)
	opts := &options.App{
		Title: "txlite", Width: geometry.Width, Height: geometry.Height, MinWidth: minWindowWidth, MinHeight: minWindowHeight,
		StartHidden: startHidden,
		AssetServer: &assetserver.Options{Assets: ui}, BackgroundColour: &options.RGBA{R: 244, G: 246, B: 250, A: 255},
		OnStartup: a.startup, OnBeforeClose: a.onBeforeClose,
		OnShutdown: func(context.Context) {
			if a.tray != nil {
				a.tray.Close()
			}
			_ = engine.Shutdown()
		},
		HideWindowOnClose: false, Bind: []any{a},
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "7c8bd4f0-0e3f-4b1b-9f1a-3b1e1d7c6a11", OnSecondInstanceLaunch: func(options.SecondInstanceData) {
			a.showWindow()
		}},
	}
	applyPlatformOptions(opts, dir)
	return wails.Run(opts)
}

func main() {
	if err := run(); err != nil {
		message := "txlite 启动失败。\n" + err.Error() + startupErrorHint()
		fmt.Fprintln(os.Stderr, message)
		systemproxy.ShowError(message)
		os.Exit(1)
	}
}
