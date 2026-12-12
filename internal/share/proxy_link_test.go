package share

import (
	"strings"
	"testing"
)

func TestSOCKS5AndHTTPProxyShareLinks(t *testing.T) {
	// 普通网页 URL 不得误识别为代理分享链接
	for _, reject := range []string{
		"https://www.google.com/search?q=test",
		"http://example.com",
		"https://example.com:8443/login",
	} {
		if HasSupportedScheme(reject) {
			t.Fatalf("HasSupportedScheme unexpectedly accepted non-proxy URL: %q", reject)
		}
	}

	for _, accept := range []string{
		"socks5://1.2.3.4:1080",
		"socks://user:pass@1.2.3.4:1080",
		"socks5h://proxy.example.com:1080",
		"http://1.2.3.4:8080",
		"https://u:p@proxy.example.com:8443/",
	} {
		if !HasSupportedScheme(accept) {
			t.Fatalf("HasSupportedScheme rejected valid proxy link: %q", accept)
		}
	}

	// SOCKS5 带特殊字符账密往返
	l1, err := Parse("socks5://alice:p%40ss%3A1@203.0.113.5:1080#S5%E8%90%BD%E5%9C%B0")
	if err != nil {
		t.Fatal(err)
	}
	if !l1.IsSOCKS5() || l1.Username != "alice" || l1.Token != "p@ss:1" || l1.Port != 1080 || l1.Name != "S5落地" {
		t.Fatalf("unexpected parsed socks5 link: %+v", l1)
	}
	l1rt, err := Parse(l1.String())
	if err != nil || l1rt.Username != l1.Username || l1rt.Token != l1.Token || l1rt.Host != l1.Host || l1rt.Port != l1.Port {
		t.Fatalf("socks5 roundtrip mismatch: %+v vs %+v (err=%v)", l1, l1rt, err)
	}

	// 兼容 socks:// Base64 凭据格式
	lB64, err := Parse("socks://YWxpY2U6czNjcmV0@1.2.3.4:1080#B64UserPass")
	if err != nil || lB64.Username != "alice" || lB64.Token != "s3cret" || lB64.Port != 1080 {
		t.Fatalf("socks b64 user:pass failed: %+v err=%v", lB64, err)
	}
	lFull, err := Parse("socks://YWxpY2U6czNjcmV0QDEuMi4zLjQ6MTA4MA==#FullB64")
	if err != nil || lFull.Username != "alice" || lFull.Token != "s3cret" || lFull.Host != "1.2.3.4" || lFull.Port != 1080 {
		t.Fatalf("socks full b64 failed: %+v err=%v", lFull, err)
	}

	// HTTPS 代理含 pin 与域名
	pin := strings.Repeat("ab", 32)
	l2, err := Parse("https://u1:p1@proxy.example.com:8443/?pin=" + pin + "#HTTPS%E4%BB%A3%E7%90%86")
	if err != nil {
		t.Fatal(err)
	}
	if !l2.IsHTTP() || !l2.TLS || l2.ServerName != "proxy.example.com" || l2.CertPin != pin {
		t.Fatalf("unexpected parsed https proxy: %+v", l2)
	}
	cChained := l2.Client("")
	cChained.Chained = true
	if err := cChained.Validate(); err != nil {
		t.Fatalf("chained https client with domain target_host should validate: %v", err)
	}
	cDirect := l2.Client("")
	if err := cDirect.Validate(); err == nil {
		t.Fatal("non-chained client with empty server_ip should fail validation")
	}
}
