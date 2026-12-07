// Package share encodes a server as a single pasteable link:
//
//	txlite://TOKEN@HOST:PORT?sni=INNER&ech=ECHCONFIG&pin=FINGERPRINT#NAME
//	txwarp://TOKEN@HOST:PORT?pbk=PUBLICKEY[&rpbk=REALITY_PBK&sni=SNI&fp=chrome&sid=SHORTID]#NAME
//	vless://UUID@HOST:PORT?encryption=none&flow=xtls-rprx-vision&security=reality&sni=SNI&fp=chrome&pbk=PUBLICKEY&sid=SHORTID&type=tcp&udp=0#NAME
//
// HOST is an IPv4 address, a bracketed IPv6 address or a domain.
package share

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/vless"
)

const (
	Scheme      = "txlite"
	WarpScheme  = "txwarp"
	VLESSScheme = "vless"
)

type Link struct {
	Protocol           string `json:"protocol,omitempty"` // "" / "txlite"、"txwarp" 或 "vless"
	Name               string `json:"name"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Token              string `json:"token"`
	ServerName         string `json:"server_name,omitempty"`
	ECHConfig          string `json:"ech_config,omitempty"` // standard base64, as in config.Client
	CertPin            string `json:"cert_pin,omitempty"`
	WarpPublicKey      string `json:"warp_public_key,omitempty"`      // TXWarp 静态 X25519 公钥（base64url）
	RealityPublicKey   string `json:"reality_public_key,omitempty"`   // VLESS REALITY X25519 公钥
	RealityShortID     string `json:"reality_short_id,omitempty"`     // VLESS REALITY ShortID
	RealityFingerprint string `json:"reality_fingerprint,omitempty"`  // VLESS REALITY uTLS 指纹
	VLESSFlow          string `json:"vless_flow,omitempty"`           // VLESS 流控（如 xtls-rprx-vision）
}

// IsWarp 报告该链接是否为全新自研二进制多路流 TCP 协议（TXWarp）。
func (l Link) IsWarp() bool { return strings.EqualFold(l.Protocol, WarpScheme) }

// IsVLESS 报告该链接是否为 VLESS + REALITY 兼容协议（vless://）。
func (l Link) IsVLESS() bool { return strings.EqualFold(l.Protocol, VLESSScheme) }

// NormalizedProtocol 返回规范化的协议标识（"txwarp"、"vless" 或 "txlite"）。
func (l Link) NormalizedProtocol() string {
	if l.IsWarp() {
		return WarpScheme
	}
	if l.IsVLESS() {
		return VLESSScheme
	}
	return Scheme
}

// HasSupportedScheme 检查字段是否以受支持的分享链接协议头开头。
func HasSupportedScheme(field string) bool {
	low := strings.ToLower(strings.TrimSpace(field))
	return strings.HasPrefix(low, Scheme+"://") ||
		strings.HasPrefix(low, WarpScheme+"://") ||
		strings.HasPrefix(low, VLESSScheme+"://")
}

func (l Link) String() string {
	q := url.Values{}
	scheme := Scheme
	if l.IsWarp() {
		scheme = WarpScheme
		q.Set("pbk", l.WarpPublicKey)
		if l.RealityPublicKey != "" && l.ServerName != "" {
			q.Set("rpbk", l.RealityPublicKey)
			q.Set("sni", l.ServerName)
			fp := strings.TrimSpace(l.RealityFingerprint)
			if fp == "" {
				fp = "chrome"
			}
			q.Set("fp", fp)
			if l.RealityShortID != "" {
				q.Set("sid", l.RealityShortID)
			}
		}
	} else if l.IsVLESS() {
		scheme = VLESSScheme
		fp := strings.TrimSpace(l.RealityFingerprint)
		if fp == "" {
			fp = "chrome"
		}
		q.Set("encryption", "none")
		if l.VLESSFlow != "" {
			q.Set("flow", l.VLESSFlow)
		}
		q.Set("security", "reality")
		q.Set("sni", l.ServerName)
		q.Set("fp", fp)
		q.Set("pbk", l.RealityPublicKey)
		if l.RealityShortID != "" {
			q.Set("sid", l.RealityShortID)
		}
		q.Set("type", "tcp")
		q.Set("udp", "0")
	} else {
		ech, _ := base64.StdEncoding.DecodeString(l.ECHConfig)
		q.Set("sni", l.ServerName)
		q.Set("ech", base64.RawURLEncoding.EncodeToString(ech))
		q.Set("pin", l.CertPin)
	}
	u := url.URL{Scheme: scheme, User: url.User(l.Token), Host: net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), RawQuery: q.Encode(), Fragment: l.Name}
	return u.String()
}

func valid32ByteKey(s string) bool {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return len(b) == 32
		}
	}
	return false
}

func Parse(raw string) (Link, error) {
	u, e := url.Parse(strings.TrimSpace(raw))
	if e != nil || u.User == nil || u.Opaque != "" {
		return Link{}, errors.New("不是有效的 txwarp://、txlite:// 或 vless:// 分享链接")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != Scheme && scheme != WarpScheme && scheme != VLESSScheme {
		return Link{}, errors.New("不是有效的 txwarp://、txlite:// 或 vless:// 分享链接")
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return Link{}, errors.New("分享链接的端口无效")
	}
	q := u.Query()
	l := Link{
		Name:  u.Fragment,
		Host:  u.Hostname(),
		Port:  port,
		Token: u.User.Username(),
	}
	if l.Host == "" || strings.ContainsAny(l.Host, ` /\@`) {
		return Link{}, errors.New("分享链接的服务器地址无效")
	}
	switch scheme {
	case WarpScheme:
		if !config.TokenValid(l.Token) {
			return Link{}, errors.New("分享链接的密钥无效")
		}
		l.Protocol = WarpScheme
		l.WarpPublicKey = strings.TrimRight(strings.TrimSpace(q.Get("pbk")), "=")
		pk, err := base64.RawURLEncoding.DecodeString(l.WarpPublicKey)
		if err != nil || len(pk) != 32 {
			return Link{}, errors.New("TXWarp 分享链接缺少有效的公钥（pbk）")
		}
		if rpbk := strings.TrimRight(strings.TrimSpace(q.Get("rpbk")), "="); rpbk != "" {
			if !valid32ByteKey(rpbk) {
				return Link{}, errors.New("TXWarp 分享链接的 REALITY 公钥（rpbk）无效")
			}
			sni, err := vless.NormalizeSNI(q.Get("sni"))
			if err != nil {
				return Link{}, errors.New("TXWarp 分享链接的伪装域名（sni）无效")
			}
			sid := strings.ToLower(strings.TrimSpace(q.Get("sid")))
			if _, err := vless.ParseShortID(sid); err != nil {
				return Link{}, err
			}
			fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
			if fp == "" {
				fp = "chrome"
			}
			l.RealityPublicKey = rpbk
			l.ServerName = sni
			l.RealityShortID = sid
			l.RealityFingerprint = fp
		}
	case VLESSScheme:
		uidBytes, err := vless.ParseUUID(l.Token)
		if err != nil {
			return Link{}, errors.New("VLESS 分享链接的用户 UUID 无效")
		}
		l.Token = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", uidBytes[0:4], uidBytes[4:6], uidBytes[6:8], uidBytes[8:10], uidBytes[10:16])
		sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
		if sec != "reality" {
			return Link{}, errors.New("仅支持 security=reality 的 VLESS 分享链接")
		}
		netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
		if netType != "" && netType != "tcp" {
			return Link{}, errors.New("不支持的 VLESS 传输方式，仅支持纯 TCP 传输")
		}
		enc := strings.ToLower(strings.TrimSpace(q.Get("encryption")))
		if enc != "" && enc != "none" {
			return Link{}, errors.New("不支持的 VLESS encryption 参数")
		}
		l.Protocol = VLESSScheme
		l.RealityPublicKey = strings.TrimRight(strings.TrimSpace(q.Get("pbk")), "=")
		if !valid32ByteKey(l.RealityPublicKey) {
			return Link{}, errors.New("VLESS 分享链接缺少有效的 REALITY 公钥（pbk）")
		}
		sid := strings.ToLower(strings.TrimSpace(q.Get("sid")))
		if _, err := vless.ParseShortID(sid); err != nil {
			return Link{}, err
		}
		l.RealityShortID = sid
		sni, err := vless.NormalizeSNI(q.Get("sni"))
		if err != nil {
			return Link{}, errors.New("VLESS 分享链接的 sni 无效")
		}
		l.ServerName = sni
		fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
		if fp == "" {
			fp = "chrome"
		}
		l.RealityFingerprint = fp
		flow := strings.TrimSpace(q.Get("flow"))
		if flow != "" && flow != vless.FlowVision && flow != vless.FlowVisionUDP443 {
			return Link{}, errors.New("不支持的 VLESS 流控参数（flow）")
		}
		l.VLESSFlow = flow
	default:
		if !config.TokenValid(l.Token) {
			return Link{}, errors.New("分享链接的密钥无效")
		}
		l.CertPin = q.Get("pin")
		if pin, e := base64.RawURLEncoding.DecodeString(l.CertPin); e != nil || len(pin) != 32 {
			return Link{}, errors.New("分享链接的自签证书指纹无效")
		}
		ech, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(q.Get("ech"), "="))
		if e != nil || len(ech) < 8 {
			return Link{}, errors.New("分享链接缺少有效的 ECH 配置")
		}
		l.ServerName = q.Get("sni")
		l.ECHConfig = base64.StdEncoding.EncodeToString(ech)
		if l.ServerName == "" || strings.ContainsAny(l.ServerName, ` /\:@`) {
			return Link{}, errors.New("分享链接的 sni 无效")
		}
	}
	if l.Name == "" {
		l.Name = l.Host
	}
	// Cut by characters: a byte cut can split a Chinese name mid-character.
	if r := []rune(l.Name); len(r) > 64 {
		l.Name = string(r[:64])
	}
	return l, nil
}

// Client builds the kernel client configuration; ip must be a literal address
// (callers resolve domain hosts first).
func (l Link) Client(ip string) config.Client {
	if l.IsWarp() {
		return config.Client{
			Protocol:           WarpScheme,
			ServerName:         l.ServerName,
			ServerIP:           ip,
			Port:               l.Port,
			Token:              l.Token,
			Transport:          "warp",
			WarpPublicKey:      l.WarpPublicKey,
			RealityPublicKey:   l.RealityPublicKey,
			RealityShortID:     l.RealityShortID,
			RealityFingerprint: l.RealityFingerprint,
			ConnectTimeout:     12,
			MaxConnections:     1024,
		}
	}
	if l.IsVLESS() {
		return config.Client{
			Protocol:           VLESSScheme,
			ServerName:         l.ServerName,
			ServerIP:           ip,
			Port:               l.Port,
			Token:              l.Token,
			Transport:          "vless",
			RealityPublicKey:   l.RealityPublicKey,
			RealityShortID:     l.RealityShortID,
			RealityFingerprint: l.RealityFingerprint,
			VLESSFlow:          l.VLESSFlow,
			ConnectTimeout:     12,
			MaxConnections:     1024,
		}
	}
	// Default to dedicated TLS 1.3 TCP tunnels ("tcp") so every flow gets its
	// own congestion window with zero H2 HoL blocking; keep 6 H2 carriers ready
	// for UDP (connect-udp) and legacy-server fallback.
	return config.Client{ServerName: l.ServerName, ServerIP: ip, Port: l.Port, Token: l.Token, Transport: "tcp", Privacy: "strict", ECHConfig: l.ECHConfig, CertPin: l.CertPin, ConnectTimeout: 15, MaxConnections: 1024, H2Connections: 6, H2RetryNew: true}
}
