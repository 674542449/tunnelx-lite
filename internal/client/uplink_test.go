package client

import "testing"

func TestIsVirtualAdapterName(t *testing.T) {
	cases := []struct {
		name     string
		alias    string
		desc     string
		hardware bool
		ifType   uint32
		want     bool
	}{
		{name: "physical-nic", alias: "以太网", desc: "Realtek PCIe GbE Family Controller", hardware: true, ifType: 6, want: false},
		{name: "hyperv-vswitch-not-vpn", alias: "vEthernet (Default Switch)", desc: "Hyper-V Virtual Ethernet Adapter", hardware: false, ifType: 6, want: false},
		{name: "mihomo-tun", alias: "Mihomo", desc: "Wintun Userspace Tunnel", hardware: false, ifType: 53, want: true},
		{name: "singbox-tun", alias: "singbox_tun", desc: "sing-tun Adapter", hardware: false, ifType: 53, want: true},
		{name: "wireguard", alias: "wg0", desc: "WireGuard Tunnel", hardware: false, ifType: 53, want: true},
		{name: "own-tunnelx", alias: "tunnelX-abcdef123456", desc: "Wintun Userspace Tunnel", hardware: false, ifType: 53, want: true},
		{name: "loopback", alias: "Loopback Pseudo-Interface 1", desc: "Software Loopback", hardware: false, ifType: ifTypeSoftwareLoopback, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isVirtualAdapterName(tc.alias, tc.desc, tc.hardware, tc.ifType); got != tc.want {
				t.Fatalf("isVirtualAdapterName(%q, %q, hw=%v, type=%d) = %v, want %v", tc.alias, tc.desc, tc.hardware, tc.ifType, got, tc.want)
			}
		})
	}
}

func TestSelectPhysicalUplink(t *testing.T) {
	t.Run("pure-physical", func(t *testing.T) {
		ifaces := map[uint32]uplinkIface{
			11: {Index: 11, Alias: "以太网", Description: "Realtek PCIe", OperUp: true, Hardware: true, IfType: 6},
		}
		routes := []uplinkRoute{
			{Family: uplinkFamilyIPv4, IfIndex: 11, PrefixLength: 0, Cost: 25},
			{Family: uplinkFamilyIPv6, IfIndex: 11, PrefixLength: 0, Cost: 25},
		}
		got := selectPhysicalUplink(ifaces, routes)
		if got.OwnTUN || got.ExternalTUN || got.ExternalTUNName != "" || got.IfIndexV4 != 11 || got.IfIndexV6 != 11 {
			t.Fatalf("unexpected uplink: %+v", got)
		}
	})

	t.Run("mihomo-0-0-0-0-hijack", func(t *testing.T) {
		ifaces := map[uint32]uplinkIface{
			6:  {Index: 6, Alias: "Mihomo", Description: "Wintun Userspace Tunnel", OperUp: true, Hardware: false, IfType: 53},
			11: {Index: 11, Alias: "以太网", Description: "Realtek PCIe", OperUp: true, Hardware: true, IfType: 6},
		}
		routes := []uplinkRoute{
			{Family: uplinkFamilyIPv4, IfIndex: 6, PrefixLength: 0, Cost: 0},
			{Family: uplinkFamilyIPv4, IfIndex: 11, PrefixLength: 0, Cost: 25},
		}
		got := selectPhysicalUplink(ifaces, routes)
		if !got.ExternalTUN || got.ExternalTUNName != "Mihomo" || got.IfIndexV4 != 11 {
			t.Fatalf("expected Mihomo conflict and physical IfIndexV4=11, got %+v", got)
		}
	})

	t.Run("split-default-route-wireguard", func(t *testing.T) {
		ifaces := map[uint32]uplinkIface{
			9:  {Index: 9, Alias: "wg-client", Description: "WireGuard Tunnel", OperUp: true, Hardware: false, IfType: 53},
			12: {Index: 12, Alias: "WLAN", Description: "Intel Wi-Fi", OperUp: true, Hardware: true, IfType: 71},
		}
		routes := []uplinkRoute{
			{Family: uplinkFamilyIPv4, IfIndex: 9, PrefixLength: 1, Cost: 5},
			{Family: uplinkFamilyIPv4, IfIndex: 12, PrefixLength: 0, Cost: 35},
		}
		got := selectPhysicalUplink(ifaces, routes)
		if !got.ExternalTUN || got.ExternalTUNName != "wg-client" || got.IfIndexV4 != 12 {
			t.Fatalf("expected split-route external TUN detection, got %+v", got)
		}
	})

	t.Run("ignore-own-tunnelx-and-disconnected-nics", func(t *testing.T) {
		ifaces := map[uint32]uplinkIface{
			2:  {Index: 2, Alias: "以太网 2", Description: "Disconnected NIC", OperUp: false, Hardware: true, IfType: 6},
			6:  {Index: 6, Alias: "Mihomo", Description: "Wintun Userspace Tunnel", OperUp: true, Hardware: false, IfType: 53},
			11: {Index: 11, Alias: "以太网", Description: "Realtek PCIe", OperUp: true, Hardware: true, IfType: 6},
			20: {Index: 20, Alias: "tunnelX-001122334455", Description: "Wintun Userspace Tunnel", OperUp: true, Hardware: false, IfType: 53},
		}
		routes := []uplinkRoute{
			{Family: uplinkFamilyIPv4, IfIndex: 2, PrefixLength: 0, Cost: 1},
			{Family: uplinkFamilyIPv4, IfIndex: 20, PrefixLength: 1, Cost: 1},
			{Family: uplinkFamilyIPv4, IfIndex: 6, PrefixLength: 0, Cost: 0},
			{Family: uplinkFamilyIPv4, IfIndex: 11, PrefixLength: 0, Cost: 25},
		}
		got := selectPhysicalUplink(ifaces, routes)
		if !got.OwnTUN || !got.ExternalTUN || got.ExternalTUNName != "Mihomo" || got.IfIndexV4 != 11 {
			t.Fatalf("expected own tunnelX and down NIC ignored while detecting Mihomo + ifIndex 11, got %+v", got)
		}
	})

	t.Run("own-tunnelx-only", func(t *testing.T) {
		ifaces := map[uint32]uplinkIface{
			11: {Index: 11, Alias: "以太网", Description: "Realtek PCIe", OperUp: true, Hardware: true, IfType: 6},
			12: {Index: 12, Alias: "tunnelX-f4534fed48b2", Description: "tun2socks Tunnel", OperUp: true, Hardware: false, IfType: 53},
		}
		routes := []uplinkRoute{
			{Family: uplinkFamilyIPv4, IfIndex: 12, PrefixLength: 1, Cost: 2},
			{Family: uplinkFamilyIPv4, IfIndex: 11, PrefixLength: 0, Cost: 16},
		}
		got := selectPhysicalUplink(ifaces, routes)
		if !got.OwnTUN || got.ExternalTUN || got.ExternalTUNName != "" || got.IfIndexV4 != 11 {
			t.Fatalf("expected OwnTUN=true without ExternalTUN conflict and IfIndexV4=11, got %+v", got)
		}
	})
}

func TestDetectPhysicalUplinkLive(t *testing.T) {
	u := DetectPhysicalUplink()
	t.Logf("DetectPhysicalUplink live: ExternalTUN=%v ExternalTUNName=%q IfIndexV4=%d IfIndexV6=%d", u.ExternalTUN, u.ExternalTUNName, u.IfIndexV4, u.IfIndexV6)
}
