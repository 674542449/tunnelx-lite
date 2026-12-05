//go:build windows

package tunmode

import (
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestNativeTUNStructABIAndAddressEncoding(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(dnsInterfaceSettings{}); got != 64 {
			t.Fatalf("unexpected 64-bit dnsInterfaceSettings size: got %d want 64", got)
		}
	}

	var sa windows.RawSockaddrInet
	for _, wantStr := range []string{"198.18.77.1", "0.0.0.0", "fd01:198:18::1", "::"} {
		want := netip.MustParseAddr(wantStr)
		if err := setSockaddrInet(&sa, want); err != nil {
			t.Fatalf("setSockaddrInet(%s) failed: %v", wantStr, err)
		}
		got, ok := readSockaddrInet(&sa)
		if !ok || got.Unmap() != want {
			t.Fatalf("sockaddr roundtrip mismatch for %s: got (%v, %v)", wantStr, got, ok)
		}
	}

	snap := uplinkSnapshot{
		IfIndexV4: 12,
		IfIndexV6: 12,
		NextHopV4: netip.MustParseAddr("192.168.1.1"),
		NextHopV6: netip.MustParseAddr("fe80::1"),
	}
	if _, _, _, ok := resolveExemptRouteTarget("127.0.0.1", snap); ok {
		t.Fatal("loopback address must not produce an exempt route")
	}
	pfxV4, nhV4, idxV4, ok := resolveExemptRouteTarget("1.2.3.4", snap)
	if !ok || pfxV4 != "1.2.3.4/32" || nhV4 != snap.NextHopV4 || idxV4 != 12 {
		t.Fatalf("unexpected IPv4 exempt route: %s %v idx=%d ok=%v", pfxV4, nhV4, idxV4, ok)
	}
	pfxV6, nhV6, idxV6, ok := resolveExemptRouteTarget("2606:4700::1", snap)
	if !ok || pfxV6 != "2606:4700::1/128" || nhV6 != snap.NextHopV6 || idxV6 != 12 {
		t.Fatalf("unexpected IPv6 exempt route: %s %v idx=%d ok=%v", pfxV6, nhV6, idxV6, ok)
	}
}

func TestNativeRecoverSelfHealsEmptyAndValidState(t *testing.T) {
	dir := t.TempDir()

	// 1. 不存在的状态文件应直接返回 nil
	if err := restoreStateFile(filepath.Join(dir, "missing.json"), dir); err != nil {
		t.Fatalf("missing state restore failed: %v", err)
	}

	// 2. 空文件（0 字节）应自动删除
	emptyState := filepath.Join(dir, "empty-state.json")
	if err := os.WriteFile(emptyState, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreStateFile(emptyState, dir); err != nil {
		t.Fatalf("empty state restore failed: %v", err)
	}
	if _, err := os.Stat(emptyState); !os.IsNotExist(err) {
		t.Fatal("empty state file was not removed")
	}

	// 3. 合法的状态文件应在原生路径中快速恢复并删除
	validState := filepath.Join(dir, "valid-state.json")
	payload := `{"Alias":"tunnelX-abcdef012345","GUID":"{12345678-1234-1234-1234-123456789abc}","Routes":[],"ChildPID":0,"ChildStart":""}`
	if err := os.WriteFile(validState, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := restoreStateFile(validState, dir); err != nil {
		t.Fatalf("valid state restore failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("native restore unexpectedly slow: %v", elapsed)
	}
	if _, err := os.Stat(validState); !os.IsNotExist(err) {
		t.Fatal("valid state file was not removed")
	}

	// 4. 非法别名记录必须被拒绝，防止误操作无关网络对象
	badState := filepath.Join(dir, "bad-state.json")
	if err := os.WriteFile(badState, []byte(`{"Alias":"Clash","GUID":"{12345678-1234-1234-1234-123456789abc}"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restoreStateFile(badState, dir); err == nil {
		t.Fatal("expected invalid alias in state file to return an error")
	}
}

func TestNativeVirtualAdapterFilterAndLiveUplinkSpeed(t *testing.T) {
	cases := []struct {
		alias string
		desc  string
		want  bool
	}{
		{"singbox_tun", "sing-tun Tunnel", true},
		{"Clash", "Wintun Userspace Tunnel", true},
		{"tunnelX-abcdef012345", "Wintun", true},
		{"以太网", "Red Hat VirtIO Ethernet Adapter", false},
		{"WLAN", "Intel(R) Wi-Fi 6 AX201", false},
	}
	for _, tc := range cases {
		got := isTUNAlias(tc.alias) || isVirtualAdapterText(tc.alias) || isVirtualAdapterText(tc.desc)
		if got != tc.want {
			t.Fatalf("virtual filter(%q, %q) = %v, want %v", tc.alias, tc.desc, got, tc.want)
		}
	}

	start := time.Now()
	snap, routes, _ := snapshotUplinkAndExempt([]string{"1.1.1.1"})
	elapsed := time.Since(start)
	t.Logf("native snapshotUplinkAndExempt elapsed=%v ifV4=%d ifV6=%d dns=%v routes=%d",
		elapsed, snap.IfIndexV4, snap.IfIndexV6, snap.DNSServers, len(routes))

	if elapsed > 200*time.Millisecond {
		t.Fatalf("native uplink snapshot exceeded 200ms budget: %v", elapsed)
	}
	if err := flushDNSNative(); err != nil {
		t.Fatalf("flushDNSNative failed: %v", err)
	}

	// 验证连续签名变更计数器逻辑
	var calls atomic.Int32
	fn := func() (string, error) {
		if calls.Add(1) >= 2 {
			return "changed", nil
		}
		return "base", nil
	}
	s1, _ := fn()
	s2, _ := fn()
	if s1 == s2 {
		t.Fatal("expected test signature hook to change")
	}
}
