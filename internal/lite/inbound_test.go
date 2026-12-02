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
	c := Config{Name: "n", Port: 443, WarpPrivateKey: warpPriv, RealityEnabled: &f, PanelPort: 8443, PanelPath: "abcdefghij", Token: NewToken(), InnerName: "a.invalid"}
	id := Identity{ECHConfig: "AAAA", CertPin: "pin"}
	for inbound, want := range map[string]struct {
		network string
		labels  string
	}{
		"":     {"", "IPv4 · TXWarp 自研 TCP,IPv6 · TXWarp 自研 TCP,IPv4 · TCP Vision,IPv6 · TCP Vision,"},
		"ipv4": {"tcp4", "IPv4 · TXWarp 自研 TCP,IPv4 · TCP Vision,"},
		"ipv6": {"tcp6", "IPv6 · TXWarp 自研 TCP,IPv6 · TCP Vision,"},
	} {
		c.Inbound = inbound
		if e := c.Validate(); e != nil {
			t.Fatal(inbound, e)
		}
		if got := c.Server(Dir(t.TempDir())).Network; got != want.network {
			t.Errorf("%q: listener network %q, want %q", inbound, got, want.network)
		}
		if gotOut := c.Server(Dir(t.TempDir())).OutboundIP; gotOut != "ipv4" {
			t.Errorf("%q: outbound policy %q, want ipv4", inbound, gotOut)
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

// The panel allows 48 characters; Chinese names must not be measured in bytes.
func TestNameLimitCountsCharacters(t *testing.T) {
	c := Config{Name: strings.Repeat("香", 48), Port: 443, PanelPort: 8443, PanelPath: "abcdefghij", Token: NewToken()}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	c.Name += "港"
	if c.Validate() == nil {
		t.Fatal("49-character name accepted")
	}
}
