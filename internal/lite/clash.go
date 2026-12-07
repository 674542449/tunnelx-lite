package lite

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/674542449/tunnelx-lite/internal/vless"
)

// ClashSubLink 描述一条可直接导入 Clash Verge (Mihomo) 的远程订阅链接。
type ClashSubLink struct {
	Label string `json:"label"`
	Host  string `json:"host"`
	URL   string `json:"url"`
}

// HasClashProxies 报告是否至少启用了一个 Mihomo 原生兼容协议。
func HasClashProxies(c Config) bool {
	return c.IsVLESSEnabled() || c.IsHy2Enabled() || c.IsTUICEnabled() || c.IsAnyTLSEnabled()
}

// ClashSubURLs 为当前可用公网出口或自定义域名生成 Clash Verge (Mihomo) 订阅链接。
func ClashSubURLs(c Config, v4, v6 string) []ClashSubLink {
	if !HasClashProxies(c) || c.SubToken == "" || c.PanelPort <= 0 {
		return []ClashSubLink{}
	}
	hosts := shareHosts(c, v4, v6)
	out := make([]ClashSubLink, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, ClashSubLink{
			Label: h.label + " · Clash Verge 订阅",
			Host:  h.host,
			URL:   "http://" + net.JoinHostPort(h.host, strconv.Itoa(c.PanelPort)) + "/sub/" + c.SubToken + "/clash.yaml",
		})
	}
	return out
}

// ClashYAML 生成完整兼容 Clash Verge (Mihomo) 的 YAML 配置及节点数量。
func ClashYAML(c Config, id Identity, v4, v6 string) (string, int, error) {
	hosts := shareHosts(c, v4, v6)
	if len(hosts) == 0 || !HasClashProxies(c) {
		return "", 0, errors.New("当前未启用 Clash Verge 兼容协议或未检测到可用地址")
	}

	var pb strings.Builder
	var names []string
	usedNames := map[string]int{}
	uniqueName := func(base, hLabel, protoSuffix string) string {
		cand := formatNodeName(base, hLabel, protoSuffix, len(hosts), len(c.Hosts) > 0)
		usedNames[cand]++
		if usedNames[cand] > 1 {
			cand = fmt.Sprintf("%s #%d", cand, usedNames[cand])
		}
		names = append(names, cand)
		return cand
	}

	var vlessPBK string
	if c.IsVLESSEnabled() {
		vlessPBK, _ = vless.RealityPublicKey(c.RealityPrivateKey)
	}
	tlsSNI := c.EffectiveTLSSNI()
	customHosts := len(c.Hosts) > 0
	hostSuffix := func(h hostEntry) string {
		if customHosts && len(hosts) > 1 {
			return "(" + h.host + ")"
		}
		return ""
	}

	for _, h := range hosts {
		suffix := hostSuffix(h)

		// 1. VLESS + REALITY + Vision
		if c.IsVLESSEnabled() && vlessPBK != "" {
			name := uniqueName(c.Name, h.label, "VLESS"+suffix)
			fmt.Fprintf(&pb, "  - name: %s\n", strconv.Quote(name))
			pb.WriteString("    type: vless\n")
			fmt.Fprintf(&pb, "    server: %s\n", strconv.Quote(h.host))
			fmt.Fprintf(&pb, "    port: %d\n", c.VLESSPort)
			fmt.Fprintf(&pb, "    uuid: %s\n", strconv.Quote(c.RealityUUID))
			pb.WriteString("    network: tcp\n")
			pb.WriteString("    tls: true\n")
			pb.WriteString("    udp: true\n")
			fmt.Fprintf(&pb, "    flow: %s\n", strconv.Quote(vless.FlowVision))
			fmt.Fprintf(&pb, "    servername: %s\n", strconv.Quote(c.RealitySNI))
			pb.WriteString("    client-fingerprint: chrome\n")
			pb.WriteString("    reality-opts:\n")
			fmt.Fprintf(&pb, "      public-key: %s\n", strconv.Quote(vlessPBK))
			if c.RealityShortID != "" {
				fmt.Fprintf(&pb, "      short-id: %s\n", strconv.Quote(c.RealityShortID))
			}
		}

		// 2. Hysteria 2
		if c.IsHy2Enabled() {
			name := uniqueName(c.Name, h.label, "Hy2"+suffix)
			fmt.Fprintf(&pb, "  - name: %s\n", strconv.Quote(name))
			pb.WriteString("    type: hysteria2\n")
			fmt.Fprintf(&pb, "    server: %s\n", strconv.Quote(h.host))
			fmt.Fprintf(&pb, "    port: %d\n", c.Hy2Port)
			fmt.Fprintf(&pb, "    password: %s\n", strconv.Quote(c.Hy2Password))
			fmt.Fprintf(&pb, "    sni: %s\n", strconv.Quote(tlsSNI))
			pb.WriteString("    alpn:\n      - h3\n")
			pb.WriteString("    skip-cert-verify: true\n")
			if id.CertPinHex != "" {
				fmt.Fprintf(&pb, "    fingerprint: %s\n", strconv.Quote(id.CertPinHex))
			}
			pb.WriteString("    udp: true\n")
			if c.Hy2Obfs == "salamander" && c.Hy2ObfsPassword != "" {
				pb.WriteString("    obfs: salamander\n")
				fmt.Fprintf(&pb, "    obfs-password: %s\n", strconv.Quote(c.Hy2ObfsPassword))
			}
		}

		// 3. TUIC v5
		if c.IsTUICEnabled() {
			name := uniqueName(c.Name, h.label, "TUIC"+suffix)
			fmt.Fprintf(&pb, "  - name: %s\n", strconv.Quote(name))
			pb.WriteString("    type: tuic\n")
			fmt.Fprintf(&pb, "    server: %s\n", strconv.Quote(h.host))
			fmt.Fprintf(&pb, "    port: %d\n", c.TUICPort)
			fmt.Fprintf(&pb, "    uuid: %s\n", strconv.Quote(c.TUICUUID))
			fmt.Fprintf(&pb, "    password: %s\n", strconv.Quote(c.TUICPassword))
			fmt.Fprintf(&pb, "    sni: %s\n", strconv.Quote(tlsSNI))
			pb.WriteString("    alpn:\n      - h3\n")
			pb.WriteString("    congestion-controller: cubic\n")
			pb.WriteString("    udp-relay-mode: native\n")
			pb.WriteString("    reduce-rtt: true\n")
			pb.WriteString("    heartbeat-interval: 10000\n")
			pb.WriteString("    skip-cert-verify: true\n")
			if id.CertPinHex != "" {
				fmt.Fprintf(&pb, "    fingerprint: %s\n", strconv.Quote(id.CertPinHex))
			}
		}

		// 4. AnyTLS
		if c.IsAnyTLSEnabled() {
			name := uniqueName(c.Name, h.label, "AnyTLS"+suffix)
			fmt.Fprintf(&pb, "  - name: %s\n", strconv.Quote(name))
			pb.WriteString("    type: anytls\n")
			fmt.Fprintf(&pb, "    server: %s\n", strconv.Quote(h.host))
			fmt.Fprintf(&pb, "    port: %d\n", c.AnyTLSPort)
			fmt.Fprintf(&pb, "    password: %s\n", strconv.Quote(c.AnyTLSPassword))
			fmt.Fprintf(&pb, "    sni: %s\n", strconv.Quote(tlsSNI))
			pb.WriteString("    client-fingerprint: chrome\n")
			pb.WriteString("    alpn:\n      - h2\n      - http/1.1\n")
			pb.WriteString("    skip-cert-verify: true\n")
			if id.CertPinHex != "" {
				fmt.Fprintf(&pb, "    fingerprint: %s\n", strconv.Quote(id.CertPinHex))
			}
			pb.WriteString("    udp: false\n")
			pb.WriteString("    idle-session-check-interval: 30\n")
			pb.WriteString("    idle-session-timeout: 30\n")
			pb.WriteString("    min-idle-session: 0\n")
		}
	}

	if len(names) == 0 {
		return "", 0, errors.New("当前未启用 Clash Verge 兼容协议或未检测到可用地址")
	}

	var doc strings.Builder
	doc.WriteString("mixed-port: 7890\n")
	doc.WriteString("allow-lan: false\n")
	doc.WriteString("mode: rule\n")
	doc.WriteString("log-level: info\n")
	doc.WriteString("ipv6: false\n\n")
	doc.WriteString("proxies:\n")
	doc.WriteString(pb.String())
	doc.WriteString("\nproxy-groups:\n")
	doc.WriteString("  - name: \"节点选择\"\n")
	doc.WriteString("    type: select\n")
	doc.WriteString("    proxies:\n")
	doc.WriteString("      - \"自动选择\"\n")
	for _, n := range names {
		fmt.Fprintf(&doc, "      - %s\n", strconv.Quote(n))
	}
	doc.WriteString("      - \"DIRECT\"\n")
	doc.WriteString("  - name: \"自动选择\"\n")
	doc.WriteString("    type: url-test\n")
	doc.WriteString("    url: \"https://www.gstatic.com/generate_204\"\n")
	doc.WriteString("    interval: 300\n")
	doc.WriteString("    tolerance: 50\n")
	doc.WriteString("    proxies:\n")
	for _, n := range names {
		fmt.Fprintf(&doc, "      - %s\n", strconv.Quote(n))
	}
	doc.WriteString("\nrules:\n")
	doc.WriteString("  - DOMAIN-SUFFIX,local,DIRECT\n")
	doc.WriteString("  - DOMAIN-SUFFIX,cn,DIRECT\n")
	doc.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
	doc.WriteString("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n")
	doc.WriteString("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n")
	doc.WriteString("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n")
	doc.WriteString("  - GEOIP,LAN,DIRECT,no-resolve\n")
	doc.WriteString("  - GEOIP,CN,DIRECT\n")
	doc.WriteString("  - MATCH,节点选择\n")
	return doc.String(), len(names), nil
}
