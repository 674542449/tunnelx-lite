//go:build windows

package main

import (
	"image/color"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/674542449/tunnelx-lite/internal/app"
	"github.com/674542449/tunnelx-lite/internal/routing"
)

func TestCreateTrayIconsWithStatusBadges(t *testing.T) {
	idle := createTrayIcon(trayIconICO, 32, nil)
	if idle == 0 {
		t.Fatal("expected non-zero HICON for idle tray icon")
	}
	defer pTrayDestroyIcon.Call(uintptr(idle))

	conn := createTrayIcon(trayIconICO, 32, &color.RGBA{R: 16, G: 185, B: 129, A: 255})
	if conn == 0 {
		t.Fatal("expected non-zero HICON for connected tray icon")
	}
	defer pTrayDestroyIcon.Call(uintptr(conn))

	warn := createTrayIcon(trayIconICO, 32, &color.RGBA{R: 245, G: 158, B: 11, A: 255})
	if warn == 0 {
		t.Fatal("expected non-zero HICON for warn tray icon")
	}
	defer pTrayDestroyIcon.Call(uintptr(warn))
}

func TestFormatTrayTooltip(t *testing.T) {
	cases := []struct {
		name string
		snap app.TraySnapshot
		want string
	}{
		{
			name: "disconnected",
			snap: app.TraySnapshot{State: "disconnected", ProxyMode: routing.Bypass},
			want: "未连接",
		},
		{
			name: "connected_bypass",
			snap: app.TraySnapshot{State: "connected", NodeName: "香港 01", ProxyMode: routing.Bypass},
			want: "已连接：香港 01（绕过大陆）",
		},
		{
			name: "connected_tun_global",
			snap: app.TraySnapshot{State: "connected", NodeName: "新加坡", ProxyMode: routing.Global, TUNActive: true},
			want: "已连接：新加坡（TUN · 全局代理）",
		},
		{
			name: "degraded",
			snap: app.TraySnapshot{State: "degraded", NodeName: "日本节点"},
			want: "连接异常：日本节点",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatTrayTooltip(tc.snap)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("tooltip=%q does not contain %q", got, tc.want)
			}
			if n := len(utf16.Encode([]rune(got))); n > 127 {
				t.Fatalf("tooltip UTF-16 length %d exceeds NOTIFYICONDATA limit", n)
			}
		})
	}

	// 超长节点名截断边界测试
	longSnap := app.TraySnapshot{
		State:     "connected",
		NodeName:  strings.Repeat("超长节点名测试", 40),
		ProxyMode: routing.Global,
		TUNActive: true,
	}
	gotLong := formatTrayTooltip(longSnap)
	if n := len(utf16.Encode([]rune(gotLong))); n > 126 {
		t.Fatalf("expected truncated UTF-16 length <= 126, got %d (%q)", n, gotLong)
	}
}

func TestAutoStartCommandAndArgsQuoting(t *testing.T) {
	cmd := buildAutoStartCommand(`C:\Program Files\txlite\txlite-client.exe`)
	want := `"C:\Program Files\txlite\txlite-client.exe" -autostart`
	if cmd != want {
		t.Fatalf("buildAutoStartCommand = %q, want %q", cmd, want)
	}
	joined := joinWindowsCmdArgs([]string{"-wait-pid", "1234", "-state-dir", `C:\My App\data`, "-enable-tun", "-auto-connect"})
	if !strings.Contains(joined, "-wait-pid 1234") || !strings.Contains(joined, `"C:\My App\data"`) || !strings.Contains(joined, "-enable-tun") {
		t.Fatalf("unexpected joined args: %q", joined)
	}
}
