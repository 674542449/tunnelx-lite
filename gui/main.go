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
)

//go:embed ui/*
var assets embed.FS

type App struct {
	engine             *app.Engine
	ctx                context.Context
	dataDir            string
	quitting           atomic.Bool
	allowClose         atomic.Bool
	closePromptPending atomic.Bool
}

type ImportResult struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
}

func (a *App) Status() map[string]any {
	s := a.engine.Status()
	s["data_directory"] = a.dataDir
	s["platform"] = runtime.GOOS
	s["arch"] = runtime.GOARCH
	if a.closePromptPending.Swap(false) {
		s["close_prompt_pending"] = true
	}
	return s
}
func (a *App) Servers() []app.ServerView { return a.engine.Servers() }
func (a *App) Import(text string) (ImportResult, error) {
	added, updated, err := a.engine.Import(text)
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
func (a *App) Rename(id, name string) error { return a.engine.Rename(id, name) }
func (a *App) Remove(id string) error       { return a.engine.Remove(id) }
func (a *App) SetDialerProxy(id, dialerID string) error {
	return a.engine.SetDialerProxy(id, dialerID)
}

// Connect always sets the Windows system proxy (except in TUN mode);
// Disconnect restores it. There is no separate switch.
func (a *App) Connect(id string) error         { return a.engine.Connect(id, true) }
func (a *App) Disconnect() error               { return a.engine.Disconnect() }
func (a *App) CancelConnect() error            { return a.engine.CancelConnect() }
func (a *App) Probe(id string) (int64, error)  { return a.engine.Probe(id) }
func (a *App) ProbeAll() []app.ProbeResult     { return a.engine.ProbeAll() }
func (a *App) CheckSites() app.SiteCheckReport { return a.engine.CheckSites() }
func (a *App) CheckDomain(domain string) (app.SiteCheckItem, error) {
	return a.engine.CheckDomain(domain)
}
func (a *App) SavePreferences(id string) error { return a.engine.SavePreferences(id) }
func (a *App) SaveProxyMode(mode, exceptions string) error {
	return a.engine.SaveProxyMode(mode, exceptions)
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
func (a *App) SaveTUN(enabled bool) error { return a.engine.SaveTUN(enabled) }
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
	if a.ctx != nil {
		rt.WindowHide(a.ctx)
	}
}

func (a *App) Quit() error {
	if !a.quitting.CompareAndSwap(false, true) {
		return nil
	}
	a.rememberWindow()
	if a.ctx != nil {
		rt.WindowHide(a.ctx)
	}
	onAppShutdownPlatform()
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
	s := a.engine.Status()
	active := s["connected"] == true || s["connection_state"] == "connecting"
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
		rt.WindowShow(ctx)
		rt.EventsEmit(ctx, "txlite:confirm-close")
		return true
	}
}

func (a *App) toggleConnection() {
	s := a.engine.Status()
	if s["connected"] == true || s["connection_state"] == "connecting" {
		_ = a.engine.Disconnect()
		return
	}
	p, _ := s["preferences"].(app.Preferences)
	if p.SelectedID == "" || a.engine.Connect(p.SelectedID, true) != nil {
		rt.WindowShow(a.ctx)
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if loadWindowState(a.dataDir).Maximised {
		rt.WindowMaximise(ctx)
	}
	a.engine.RestoreProxyAtStartup()
	// Shutting down or signing out while connected must not leave Windows
	// pointing at a proxy or TUN NRPT DNS rule that is about to disappear.
	watchSessionEnd(func() { _ = a.engine.ReleaseNetwork() })
	startTray(
		ctx,
		func() { rt.WindowShow(ctx) },
		a.toggleConnection,
		func() { _ = a.Quit() },
	)
}

func run() error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("无法确定程序所在位置")
	}
	stateDir := flag.String("state-dir", "", "independent data directory")
	flag.Parse()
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
	a := &App{engine: engine, dataDir: dir}
	ui, err := fs.Sub(assets, "ui")
	if err != nil {
		return err
	}
	geometry := loadWindowState(dir)
	opts := &options.App{
		Title: "txlite", Width: geometry.Width, Height: geometry.Height, MinWidth: 800, MinHeight: 540,
		AssetServer: &assetserver.Options{Assets: ui}, BackgroundColour: &options.RGBA{R: 244, G: 246, B: 250, A: 255},
		OnStartup: a.startup, OnBeforeClose: a.onBeforeClose,
		OnShutdown: func(context.Context) { onAppShutdownPlatform(); _ = engine.Shutdown() }, HideWindowOnClose: false, Bind: []any{a},
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "7c8bd4f0-0e3f-4b1b-9f1a-3b1e1d7c6a11", OnSecondInstanceLaunch: func(options.SecondInstanceData) {
			if a.ctx != nil {
				rt.WindowShow(a.ctx)
			}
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
