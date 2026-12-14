package systemproxy

import (
	"slices"
	"testing"
)

func TestParseDarwinNetworkOutput(t *testing.T) {
	svcOut := `An asterisk (*) denotes that a network service is disabled.
Wi-Fi
Thunderbolt Bridge
*iPhone USB
USB 10/100/1000 LAN
`
	wantSvcs := []string{"Wi-Fi", "Thunderbolt Bridge", "USB 10/100/1000 LAN"}
	if got := parseNetworkServices(svcOut); !slices.Equal(got, wantSvcs) {
		t.Fatalf("parseNetworkServices got=%#v want=%#v", got, wantSvcs)
	}

	routeOut := `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDefaultInterface(routeOut); got != "en0" {
		t.Fatalf("parseDefaultInterface got=%q want=en0", got)
	}

	hwOut := `Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 00:00:00:00:00:00

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: a4:83:e7:00:11:22
`
	if got := parseHardwarePortService(hwOut, "en0"); got != "Wi-Fi" {
		t.Fatalf("parseHardwarePortService got=%q want=Wi-Fi", got)
	}

	infoWithIP := `DHCP Configuration
IP address: 192.168.1.45
Subnet mask: 255.255.255.0
Router: 192.168.1.1
`
	infoWithoutIP := `DHCP Configuration
IP address: none
`
	if !parseServiceHasIP(infoWithIP) {
		t.Fatal("expected parseServiceHasIP true when IPv4 assigned")
	}
	if parseServiceHasIP(infoWithoutIP) {
		t.Fatal("expected parseServiceHasIP false when IP address is none")
	}

	proxyOut := `Enabled: Yes
Server: 127.0.0.1
Port: 8088
Authenticated Proxy Enabled: 0
`
	ep := parseProxyState(proxyOut)
	if !ep.Enabled || ep.Server != "127.0.0.1" || ep.Port != 8088 || ep.Addr() != "127.0.0.1:8088" {
		t.Fatalf("unexpected parseProxyState result: %+v", ep)
	}

	autoOut := `URL: http://127.0.0.1:9000/proxy.pac
Enabled: Yes
`
	ap := parseAutoProxyState(autoOut)
	if !ap.Enabled || ap.URL != "http://127.0.0.1:9000/proxy.pac" {
		t.Fatalf("unexpected parseAutoProxyState result: %+v", ap)
	}

	if got := parseBypassDomains("There aren't any bypass domains set on Wi-Fi.\n"); len(got) != 0 {
		t.Fatalf("expected empty bypass domains, got %#v", got)
	}
	wantBypass := []string{"localhost", "127.0.0.1", "*.local"}
	if got := parseBypassDomains("localhost\n127.0.0.1\n*.local\n"); !slices.Equal(got, wantBypass) {
		t.Fatalf("parseBypassDomains got=%#v want=%#v", got, wantBypass)
	}
}
