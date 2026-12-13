package app

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/674542449/tunnelx-lite/internal/routing"
	"github.com/674542449/tunnelx-lite/internal/share"
)

func TestSaveDirectProcessesPersistence(t *testing.T) {
	dir := t.TempDir()
	eng, err := New(dir, Settings{
		SOCKS: chainFreeAddr(t),
		HTTP:  chainFreeAddr(t),
		Web:   chainFreeAddr(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := eng.SaveDirectProcesses("myapp, \"D:\\Tools\\helper.exe\"\nMYAPP.EXE")
	if err != nil {
		t.Fatalf("SaveDirectProcesses failed: %v", err)
	}
	want := []string{"myapp.exe", `D:\Tools\helper.exe`}
	if !slices.Equal(rules, want) {
		t.Fatalf("unexpected normalized rules: got=%#v want=%#v", rules, want)
	}
	_ = eng.Close()

	// 重新加载并验证持久化
	eng2, err := New(dir, Settings{
		SOCKS: chainFreeAddr(t),
		HTTP:  chainFreeAddr(t),
		Web:   chainFreeAddr(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()

	got, _ := eng2.Status()["direct_processes"].([]string)
	if !slices.Equal(got, want) {
		t.Fatalf("expected persisted direct_processes=%#v, got=%#v", want, got)
	}
}

func TestProcessDirectHotReloadBypassWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows process owner lookup only runs on Windows")
	}

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-site")
	}))
	defer site.Close()

	s5Addr, s5Connects := startChainTestSOCKS5(t, "u", "p", "proc-direct.txlite.org", site.Listener.Addr().String())
	s5Host, s5PortStr, _ := net.SplitHostPort(s5Addr)
	s5Port, _ := strconv.Atoi(s5PortStr)

	dir := t.TempDir()
	eng, err := New(dir, Settings{
		SOCKS: chainFreeAddr(t),
		HTTP:  chainFreeAddr(t),
		Web:   chainFreeAddr(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	s5Link := share.Link{
		Protocol: share.SOCKS5Scheme,
		Name:     "MockSOCKS5",
		Host:     s5Host,
		Port:     s5Port,
		Username: "u",
		Token:    "p",
	}
	if added, _, err := eng.Import(s5Link.String()); err != nil || added != 1 {
		t.Fatalf("Import failed: added=%d err=%v", added, err)
	}
	srvID := eng.Servers()[0].ID

	if err := eng.SaveProxyMode(routing.Global, ""); err != nil {
		t.Fatal(err)
	}
	if err := eng.Connect(srvID, false); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	proxyURL, _ := url.Parse("http://" + eng.Settings().HTTP)
	hc := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
	}

	// 1. 未设置进程直连前：全局代理模式必须通过 SOCKS5 出站
	resp, err := hc.Get("http://proc-direct.txlite.org/before")
	if err != nil {
		t.Fatalf("initial GET via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok-from-site" {
		t.Fatalf("unexpected response body: %q", string(body))
	}
	if s5Connects.Load() < 1 {
		t.Fatalf("expected >= 1 proxied request before process rule, got %d", s5Connects.Load())
	}

	// 2. 运行期热更新：将当前测试进程加入直连规则
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveDirectProcesses(filepath.Base(exe)); err != nil {
		t.Fatalf("SaveDirectProcesses hot reload failed: %v", err)
	}

	// 发起对不可达公网保留地址的请求：若走直连则绕开 SOCKS5，且记录 process_direct 诊断日志
	hc.Timeout = 1500 * time.Millisecond
	resp2, _ := hc.Get("http://203.0.113.10:80/after")
	if resp2 != nil {
		_ = resp2.Body.Close()
	}

	_ = eng.Disconnect()

	// 验证诊断日志：规则生效前 proc-direct.txlite.org:80 走 proxy，热更新后 203.0.113.10:80 命中 process_direct
	logFiles, err := filepath.Glob(filepath.Join(dir, "logs", "*.jsonl"))
	if err != nil || len(logFiles) == 0 {
		t.Fatalf("expected diagnostic log file in %s, err=%v", dir, err)
	}
	var sawProxyBefore, sawProcessDirectAfter bool
	exeBase := filepath.Base(exe)
	for _, lf := range logFiles {
		b, rerr := os.ReadFile(lf)
		if rerr != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, `"target":"proc-direct.txlite.org:80"`) && strings.Contains(line, `"route":"proxy"`) {
				sawProxyBefore = true
			}
			if strings.Contains(line, `"target":"203.0.113.10:80"`) && strings.Contains(line, `"rule":"process_direct"`) && strings.Contains(line, exeBase) {
				sawProcessDirectAfter = true
			}
		}
	}
	if !sawProxyBefore {
		t.Fatal("expected proc-direct.txlite.org:80 to route via proxy before process_direct rule")
	}
	if !sawProcessDirectAfter {
		t.Fatalf("expected 203.0.113.10:80 to hit process_direct for %s after hot reload", exeBase)
	}
}
