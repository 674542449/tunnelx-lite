package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestRejectUnsafeClientConfiguration(t *testing.T) {
	validToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	base := Client{
		Protocol:      "txwarp",
		ServerName:    "itunes.apple.com",
		ServerIP:      "127.0.0.1",
		Port:          8443,
		Token:         validToken,
		WarpPublicKey: validToken,
	}
	for _, mutate := range []func(*Client){
		func(c *Client) { c.ServerIP = "bootstrap.example" },
		func(c *Client) { c.HTTPListen = "0.0.0.0:8088" },
		func(c *Client) { c.Token = "short" },
		func(c *Client) { c.Protocol = "txlite"; c.Transport = "" },
		func(c *Client) { c.Protocol = "h3"; c.Transport = "h3" },
		func(c *Client) { c.Protocol = ""; c.Transport = "auto" },
		func(c *Client) { c.Protocol = "hysteria2"; c.Transport = "hysteria2"; c.Token = "" },
		func(c *Client) { c.Protocol = "hysteria2"; c.Transport = "hysteria2"; c.CertPin = "badpin" },
		func(c *Client) { c.Protocol = "tuic"; c.Transport = "tuic"; c.UUID = "not-a-uuid" },
		func(c *Client) { c.Protocol = "anytls"; c.Transport = "anytls"; c.Token = "" },
	} {
		c := base
		mutate(&c)
		if c.Validate() == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
	for _, input := range []string{`{"unexpected":1}`, `{} {}`} {
		p := filepath.Join(t.TempDir(), "client.json")
		os.WriteFile(p, []byte(input), 0600)
		if Read(p, new(Client)) == nil {
			t.Fatal("ambiguous configuration accepted")
		}
	}
}

func TestRejectUnsafeTargetPreferences(t *testing.T) {
	validKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	base := Server{
		WarpListen:     ":10001",
		WarpPrivateKey: validKey,
		Tokens:         []string{base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))},
	}
	for _, rule := range []map[string][]string{
		{"download.test": {"127.0.0.1"}},
		{"download.test": {"10.0.0.1"}},
		{"download.test": {"not-an-ip"}},
		{"*.test": {"1.1.1.1"}},
		{"Download.Test": {"1.1.1.1"}},
	} {
		c := base
		c.PreferredTargetIPs = rule
		if c.Validate() == nil {
			t.Fatal("unsafe or ambiguous preference accepted")
		}
	}

	dup := Server{
		WarpListen:        ":443",
		WarpPrivateKey:    validKey,
		Tokens:            []string{base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))},
		VLESSListen:       ":443",
		RealityUUID:       "11111111-1111-4111-8111-111111111111",
		RealityPrivateKey: validKey,
		RealityDest:       "itunes.apple.com:443",
	}
	if dup.Validate() == nil {
		t.Fatal("expected duplicate port across protocols to be rejected")
	}

	leadingZero := base
	leadingZero.WarpListen = ":0443"
	if leadingZero.Validate() == nil {
		t.Fatal("expected leading zero port to be rejected")
	}

	outOfRange := base
	outOfRange.WarpListen = ":99999"
	if outOfRange.Validate() == nil {
		t.Fatal("expected out-of-range port to be rejected")
	}
}
