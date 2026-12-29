//go:build windows

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/674542449/tunnelx-lite/internal/app"
)

func TestAppSaveDirectProcessesBinding(t *testing.T) {
	dir := t.TempDir()
	eng, err := app.New(dir, app.Settings{
		SOCKS: "127.0.0.1:0",
		HTTP:  "127.0.0.1:0",
		Web:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Shutdown()

	a := &App{engine: eng, dataDir: dir}
	saved, err := a.SaveDirectProcesses("myapp，\"D:\\Tools\\worker.exe\"")
	if err != nil {
		t.Fatalf("App.SaveDirectProcesses failed: %v", err)
	}
	want := []string{"myapp.exe", `D:\Tools\worker.exe`}
	if !slices.Equal(saved, want) {
		t.Fatalf("unexpected returned rules: got=%#v want=%#v", saved, want)
	}

	gotStatus, _ := a.Status()["direct_processes"].([]string)
	if !slices.Equal(gotStatus, want) {
		t.Fatalf("expected Status direct_processes=%#v, got=%#v", want, gotStatus)
	}

	cleared, err := a.SaveDirectProcesses("")
	if err != nil {
		t.Fatalf("App.SaveDirectProcesses clear failed: %v", err)
	}
	if len(cleared) != 0 {
		t.Fatalf("expected empty slice after clear, got=%#v", cleared)
	}
}

func TestAppPlanAFeaturesBindings(t *testing.T) {
	dir := t.TempDir()
	eng, err := app.New(dir, app.Settings{
		SOCKS: "127.0.0.1:0",
		HTTP:  "127.0.0.1:0",
		Web:   "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Shutdown()

	a := &App{engine: eng, dataDir: dir}

	// 启动偏好保存与 Status 透出
	if err := a.SaveAutoConnect(true); err != nil {
		t.Fatalf("SaveAutoConnect failed: %v", err)
	}
	if err := a.SaveStartMinimized(true); err != nil {
		t.Fatalf("SaveStartMinimized failed: %v", err)
	}
	st := a.Status()
	if st["auto_connect"] != true || st["start_minimized"] != true || st["auto_start_supported"] != true {
		t.Fatalf("unexpected startup flags in Status: auto_connect=%v start_minimized=%v auto_start_supported=%v",
			st["auto_connect"], st["start_minimized"], st["auto_start_supported"])
	}

	// SwitchTUN 在未连接状态下正常切换偏好
	if err := a.SwitchTUN(true); err != nil {
		t.Fatalf("SwitchTUN(true) failed: %v", err)
	}
	if !eng.TUNEnabled() {
		t.Fatal("expected TUNEnabled=true after SwitchTUN(true)")
	}
	if err := a.SwitchTUN(false); err != nil {
		t.Fatalf("SwitchTUN(false) failed: %v", err)
	}

	// SwitchProxyMode 切换路由模式时保留自定义直连域名
	if err := a.SaveProxyMode("bypass_cn", "corp.example.com\n10.20.0.0/16"); err != nil {
		t.Fatalf("SaveProxyMode failed: %v", err)
	}
	if err := eng.SwitchProxyMode("global"); err != nil {
		t.Fatalf("SwitchProxyMode(global) failed: %v", err)
	}
	snap := eng.TraySnapshot()
	if snap.ProxyMode != "global" || snap.State != "disconnected" {
		t.Fatalf("unexpected TraySnapshot: %+v", snap)
	}
	st2 := a.Status()
	pref, _ := st2["preferences"].(app.Preferences)
	if len(pref.DirectDomains) != 2 {
		t.Fatalf("SwitchProxyMode dropped direct domains: %#v", pref.DirectDomains)
	}

	// 批量删除失效节点 RemoveBatch
	res, err := a.Import("socks5://1.1.1.1:1080#NodeA\nsocks5://2.2.2.2:1080#NodeB\nsocks5://3.3.3.3:1080#NodeC")
	if err != nil || res.Added != 3 {
		t.Fatalf("Import failed: res=%+v err=%v", res, err)
	}
	srvs := a.Servers()
	if len(srvs) != 3 {
		t.Fatalf("expected 3 servers, got %d", len(srvs))
	}
	rmRes, err := a.RemoveBatch([]string{srvs[0].ID, srvs[2].ID})
	if err != nil {
		t.Fatalf("RemoveBatch failed: %v", err)
	}
	if rmRes.Removed != 2 || rmRes.Skipped != 0 {
		t.Fatalf("unexpected RemoveBatchResult: %+v", rmRes)
	}
	if rem := a.Servers(); len(rem) != 1 || rem[0].Name != "NodeB" {
		t.Fatalf("unexpected remaining servers after RemoveBatch: %+v", rem)
	}
}

func TestWindowStatePortraitDefaultAndMigration(t *testing.T) {
	dir := t.TempDir()
	// 1. 全新目录默认竖屏尺寸
	st := loadWindowState(dir)
	if st.Width != defaultWindowWidth || st.Height != defaultWindowHeight || st.Maximised {
		t.Fatalf("unexpected default windowState: %+v", st)
	}
	// 2. 旧版横屏 window.json（无 layout:2）自动迁移为竖屏默认尺寸
	legacy := []byte(`{"width":1020,"height":680,"maximised":true}`)
	if err := os.WriteFile(filepath.Join(dir, "window.json"), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated := loadWindowState(dir)
	if migrated.Width != defaultWindowWidth || migrated.Height != defaultWindowHeight || migrated.Maximised {
		t.Fatalf("expected legacy landscape window.json to reset to portrait defaults, got %+v", migrated)
	}
	// 3. 新版竖屏保存的尺寸正常保留
	modern := []byte(`{"layout":2,"width":440,"height":760,"maximised":false}`)
	if err := os.WriteFile(filepath.Join(dir, "window.json"), modern, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := loadWindowState(dir)
	if loaded.Width != 440 || loaded.Height != 760 || loaded.Layout != windowLayoutVersion {
		t.Fatalf("expected v2 windowState preserved, got %+v", loaded)
	}
}
