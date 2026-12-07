package lite

import (
	"strings"
	"testing"

	"github.com/674542449/tunnelx-lite/internal/warp"
)

func TestInboundFamilyShapesListenerAndLinks(t *testing.T) {
	warpPriv, _, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f := false
	on := true
	c := Config{
		Name:           "n",
		WarpEnabled:    &on,
		Port:           10001,
		WarpPrivateKey: warpPriv,
		RealityEnabled: &f,
		Hy2Enabled:     &on,
		Hy2Port:        10002,
		Hy2Password:    "hy2-pass",
		TUICEnabled:    &on,
		TUICPort:       10003,
		TUICUUID:       "11111111-1111-4111-8111-111111111111",
		TUICPassword:   "tuic-pass",
		AnyTLSEnabled:  &on,
		AnyTLSPort:     10004,
		AnyTLSPassword: "anytls-pass",
		TLSSNI:         "bing.com",
		PanelPort:      8443,
		PanelPath:      "abcdefghij",
		Token:          NewToken(),
	}
	id := Identity{CertPinHex: strings.Repeat("a", 64)}
	for inbound, want := range map[string]struct {
		network string
		labels  string
	}{
		"":     {"", "IPv4 · TXWarp（TCP）,IPv6 · TXWarp（TCP）,IPv4 · Hysteria 2（UDP）,IPv6 · Hysteria 2（UDP）,IPv4 · TUIC v5（UDP）,IPv6 · TUIC v5（UDP）,IPv4 · AnyTLS（TCP）,IPv6 · AnyTLS（TCP）,"},
		"ipv4": {"tcp4", "IPv4 · TXWarp（TCP）,IPv4 · Hysteria 2（UDP）,IPv4 · TUIC v5（UDP）,IPv4 · AnyTLS（TCP）,"},
		"ipv6": {"tcp6", "IPv6 · TXWarp（TCP）,IPv6 · Hysteria 2（UDP）,IPv6 · TUIC v5（UDP）,IPv6 · AnyTLS（TCP）,"},
	} {
		c.Inbound = inbound
		if e := c.Validate(); e != nil {
			t.Fatal(inbound, e)
		}
		srv := c.Server(Dir(t.TempDir()))
		if srv.Network != want.network {
			t.Errorf("%q: listener network %q, want %q", inbound, srv.Network, want.network)
		}
		if srv.OutboundIP != "ipv4" {
			t.Errorf("%q: outbound policy %q, want ipv4", inbound, srv.OutboundIP)
		}
		labels := ""
		for _, l := range Links(c, id, "203.0.113.5", "2001:db8::5") {
			labels += l.Label + ","
		}
		if labels != want.labels {
			t.Errorf("%q: links %q, want %q", inbound, labels, want.labels)
		}
	}
	c.Inbound = "both"
	if c.Validate() == nil {
		t.Fatal("unknown inbound accepted")
	}
}

func TestNameLimitCountsCharacters(t *testing.T) {
	c := Config{Name: strings.Repeat("香", 48), Port: 10001, PanelPort: 8443, PanelPath: "abcdefghij", Token: NewToken()}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	c.Name += "港"
	if c.Validate() == nil {
		t.Fatal("49-character name accepted")
	}
}
