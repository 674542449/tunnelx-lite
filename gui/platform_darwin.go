//go:build darwin

package main

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	rt "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/674542449/tunnelx-lite/internal/app"
)

//go:embed build/appicon.png
var appIcon []byte

type trayCallbacks struct {
	Snapshot func() app.TraySnapshot
	OnShow   func()
	OnToggle func()
	OnMode   func(mode string)
	OnQuit   func()
}

type trayHandle struct{}

func startTray(context.Context, trayCallbacks) *trayHandle { return nil }
func (*trayHandle) Refresh()                               {}
func (*trayHandle) Close()                                 {}

func autoStartSupported() bool                           { return false }
func setAutoStartRegistry(bool, string) error            { return errors.New("当前系统暂不支持开机自启开关") }
func syncAutoStartRegistry(bool, string) bool            { return false }
func relaunchElevated(string, []string) error            { return errors.New("当前系统不支持以管理员身份重启") }
func waitForProcessExit(int, time.Duration)              {}

func watchSessionEnd(onEnd func()) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-ch
		onEnd()
	}()
}

func openLogsDir(dir string) error {
	return exec.Command("open", filepath.Join(dir, "logs")).Start()
}

func dataDirectory(exeDir, stateDir string) (string, error) {
	if stateDir != "" {
		return filepath.Abs(stateDir)
	}
	if info, err := os.Stat(filepath.Join(exeDir, "portable")); err == nil && info.IsDir() {
		return filepath.Join(exeDir, "portable"), nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(cfgDir) == "" {
		return "", errors.New("无法确定本机应用数据目录，请使用 -state-dir 指定可写位置")
	}
	return filepath.Join(cfgDir, "txlite"), nil
}

func browseProcessExe(ctx context.Context) (string, error) {
	return rt.OpenFileDialog(ctx, rt.OpenDialogOptions{
		Title: "选择应用程序",
	})
}

func applyPlatformOptions(opts *options.App, _ string) {
	opts.Mac = &mac.Options{
		TitleBar:                     mac.TitleBarDefault(),
		Appearance:                   mac.DefaultAppearance,
		DisableEscapeExitsFullscreen: true,
		About: &mac.AboutInfo{
			Title:   "txlite",
			Message: "多协议安全代理客户端（Apple Silicon）",
			Icon:    appIcon,
		},
	}
}

func startupErrorHint() string { return "" }
