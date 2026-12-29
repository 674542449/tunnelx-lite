//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	rt "github.com/wailsapp/wails/v2/pkg/runtime"
)

const webView2URL = "https://developer.microsoft.com/en-us/microsoft-edge/webview2/"

func openLogsDir(dir string) error {
	return exec.Command("explorer.exe", filepath.Join(dir, "logs")).Start()
}

func dataDirectory(exeDir, stateDir string) (string, error) {
	if stateDir != "" {
		return filepath.Abs(stateDir)
	}
	// A "portable" folder next to the program keeps everything beside it.
	if info, err := os.Stat(filepath.Join(exeDir, "portable")); err == nil && info.IsDir() {
		return filepath.Join(exeDir, "portable"), nil
	}
	local := os.Getenv("LOCALAPPDATA")
	if strings.TrimSpace(local) == "" {
		return "", errors.New("无法确定本机应用数据目录，请使用 -state-dir 指定可写位置")
	}
	return filepath.Join(local, "txlite"), nil
}

func browseProcessExe(ctx context.Context) (string, error) {
	return rt.OpenFileDialog(ctx, rt.OpenDialogOptions{
		Title:   "选择需要直连的程序 (.exe)",
		Filters: []rt.FileFilter{{DisplayName: "可执行程序 (*.exe)", Pattern: "*.exe"}},
	})
}

func applyPlatformOptions(opts *options.App, dir string) {
	messages := windows.DefaultMessages()
	messages.MissingRequirements, messages.Error = "txlite · 缺少运行环境", "txlite · 启动失败"
	messages.Webview2NotInstalled = "Microsoft Edge WebView2 运行时尚未安装或需要更新"
	messages.ContactAdmin = "txlite 需要 Microsoft Edge WebView2 Runtime。\n请从微软官网安装 Evergreen Runtime 后重新打开：\n" + webView2URL
	opts.Windows = &windows.Options{
		Theme:               windows.SystemDefault,
		Messages:            messages,
		WebviewUserDataPath: filepath.Join(dir, "webview2"),
	}
}

func startupErrorHint() string {
	return "\n\n如果提示 WebView2 缺失，请安装：" + webView2URL
}
