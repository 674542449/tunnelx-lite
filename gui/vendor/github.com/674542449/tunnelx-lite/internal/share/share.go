// Package share 负责五种协议分享链接的解析、序列化与客户端配置映射：
//
//	txwarp://TOKEN@HOST:PORT?pbk=PUBLICKEY[&rpbk=REALITY_PBK&sni=SNI&fp=chrome&sid=SHORTID]#NAME
//	vless://UUID@HOST:PORT?encryption=none&flow=xtls-rprx-vision&security=reality&sni=SNI&fp=chrome&pbk=PUBLICKEY&sid=SHORTID&type=tcp#NAME
//	hysteria2://PASSWORD@HOST:PORT/?sni=SNI&pinSHA256=HEX64&insecure=1[&obfs=salamander&obfs-password=OBFSPASS]#NAME
//	tuic://UUID:PASSWORD@HOST:PORT?congestion_control=bbr&alpn=h3&sni=SNI&udp_relay_mode=native&allow_insecure=1&pin=HEX64#NAME
//	anytls://PASSWORD@HOST:PORT/?sni=SNI&insecure=1&pin=HEX64#NAME
//	socks5://[USER:PASS@]HOST:PORT#NAME
//	http(s)://[USER:PASS@]HOST:PORT#NAME
//
// 其中 HOST 为 IPv4、方括号包裹的 IPv6 或域名。
package share

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/vless"
)

const (
	WarpScheme     = "txwarp"
	VLESSScheme    = "vless"
	Hy2Scheme      = "hysteria2"
	Hy2AltScheme   = "hy2"
	TUICScheme     = "tuic"
	AnyTLSScheme   = "anytls"
	SOCKS5Scheme   = "socks5"
	SOCKSAltScheme = "socks"
	SOCKS5HScheme  = "socks5h"
	HTTPScheme     = "http"
	HTTPSScheme    = "https"
)

type Link struct {
	Protocol           string `json:"protocol"` // "txwarp"、"vless"、"hysteria2"、"tuic"、"anytls"、"socks5" 或 "http"
	Name               string `json:"name"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	Username           string `json:"username,omitempty"`           // socks5 / http 用户名
	Token              string `json:"token"`                        // txwarp 密钥 / vless UUID / hy2, tuic, anytls, socks5, http 密码
	TLS                bool   `json:"tls,omitempty"`                // https 出站代理启用 TLS
	UUID               string `json:"uuid,omitempty"`               // tuic UUID
	ServerName         string `json:"server_name,omitempty"`        // REALITY SNI 或 TLS SNI
	CertPin            string `json:"cert_pin,omitempty"`           // 64 位小写 hex 叶子证书 SHA-256 指纹
	Insecure           bool   `json:"insecure,omitempty"`           // 跳过 CA 验证（自签名证书第三方兼容标识）
	WarpPublicKey      string `json:"warp_public_key,omitempty"`    // TXWarp 静态 X25519 公钥（base64url）
	RealityPublicKey   string `json:"reality_public_key,omitempty"` // REALITY X25519 公钥
	RealityShortID     string `json:"reality_short_id,omitempty"`   // REALITY ShortID
	RealityFingerprint string `json:"reality_fingerprint,omitempty"`
	VLESSFlow          string `json:"vless_flow,omitempty"`
	Obfs               string `json:"obfs,omitempty"` // hysteria2 混淆类型（如 salamander）
	ObfsPassword       string `json:"obfs_password,omitempty"`
	UpMbps             int    `json:"up_mbps,omitempty"`
	DownMbps           int    `json:"down_mbps,omitempty"`
	ALPN               string `json:"alpn,omitempty"`
	UDPRelayMode       string `json:"udp_relay_mode,omitempty"` // tuic: native / quic
}

func (l Link) IsWarp() bool   { return strings.EqualFold(l.Protocol, WarpScheme) }
func (l Link) IsVLESS() bool  { return strings.EqualFold(l.Protocol, VLESSScheme) }
func (l Link) IsHy2() bool    { p := strings.ToLower(l.Protocol); return p == Hy2Scheme || p == Hy2AltScheme }
func (l Link) IsTUIC() bool   { return strings.EqualFold(l.Protocol, TUICScheme) }
func (l Link) IsAnyTLS() bool { return strings.EqualFold(l.Protocol, AnyTLSScheme) }
func (l Link) IsSOCKS5() bool {
	p := strings.ToLower(strings.TrimSpace(l.Protocol))
	return p == SOCKS5Scheme || p == SOCKSAltScheme || p == SOCKS5HScheme
}
func (l Link) IsHTTP() bool {
	p := strings.ToLower(strings.TrimSpace(l.Protocol))
	return p == HTTPScheme || p == HTTPSScheme
}

// SupportsUDP 报告当前节点协议是否支持 UDP 转发（五协议及 SOCKS5 均支持，仅 HTTP CONNECT 不支持）。
func (l Link) SupportsUDP() bool {
	return l.IsWarp() || l.IsVLESS() || l.IsHy2() || l.IsTUIC() || l.IsAnyTLS() || l.IsSOCKS5()
}

// NormalizedProtocol 返回规范化协议标识（"txwarp"、"vless"、"hysteria2"、"tuic"、"anytls"、"socks5" 或 "http"）。
func (l Link) NormalizedProtocol() string {
	switch {
	case l.IsWarp():
		return WarpScheme
	case l.IsVLESS():
		return VLESSScheme
	case l.IsHy2():
		return Hy2Scheme
	case l.IsTUIC():
		return TUICScheme
	case l.IsAnyTLS():
		return AnyTLSScheme
	case l.IsSOCKS5():
		return SOCKS5Scheme
	case l.IsHTTP():
		return HTTPScheme
	default:
		return strings.ToLower(strings.TrimSpace(l.Protocol))
	}
}

// HasSupportedScheme 检查字符串是否为受支持的分享或代理链接。
// 对 http:// 与 https:// 额外要求显式端口且路径为空或 "/"，避免误导入普通网页链接。
func HasSupportedScheme(field string) bool {
	trimmed := strings.TrimSpace(field)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, WarpScheme+"://") ||
		strings.HasPrefix(low, VLESSScheme+"://") ||
		strings.HasPrefix(low, Hy2Scheme+"://") ||
		strings.HasPrefix(low, Hy2AltScheme+"://") ||
		strings.HasPrefix(low, TUICScheme+"://") ||
		strings.HasPrefix(low, AnyTLSScheme+"://") ||
		strings.HasPrefix(low, SOCKS5Scheme+"://") ||
		strings.HasPrefix(low, SOCKSAltScheme+"://") ||
		strings.HasPrefix(low, SOCKS5HScheme+"://") {
		return true
	}
	if strings.HasPrefix(low, HTTPScheme+"://") || strings.HasPrefix(low, HTTPSScheme+"://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Hostname() == "" || strings.TrimSpace(u.Port()) == "" {
			return false
		}
		if u.Path != "" && u.Path != "/" {
			return false
		}
		return true
	}
	return false
}

func boolQuery(q url.Values, keys ...string) bool {
	for _, k := range keys {
		switch strings.ToLower(strings.TrimSpace(q.Get(k))) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func (l Link) String() string {
	q := url.Values{}
	proto := l.NormalizedProtocol()
	var user *url.Userinfo
	path := ""

	switch proto {
	case WarpScheme:
		user = url.User(l.Token)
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

	case VLESSScheme:
		user = url.User(l.Token)
		fp := strings.TrimSpace(l.RealityFingerprint)
		if fp == "" {
			fp = "chrome"
		}
		q.Set("encryption", "none")
		flow := strings.TrimSpace(l.VLESSFlow)
		if flow != "" {
			q.Set("flow", flow)
		}
		q.Set("security", "reality")
		q.Set("sni", l.ServerName)
		q.Set("fp", fp)
		q.Set("pbk", l.RealityPublicKey)
		if l.RealityShortID != "" {
			q.Set("sid", l.RealityShortID)
		}
		q.Set("type", "tcp")

	case Hy2Scheme:
		user = url.User(l.Token)
		path = "/"
		if l.ServerName != "" {
			q.Set("sni", l.ServerName)
		}
		if l.CertPin != "" {
			q.Set("pinSHA256", l.CertPin)
		}
		if l.Insecure || l.CertPin != "" {
			q.Set("insecure", "1")
		}
		if l.Obfs == "salamander" && l.ObfsPassword != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", l.ObfsPassword)
		}
		if l.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(l.UpMbps))
		}
		if l.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(l.DownMbps))
		}

	case TUICScheme:
		user = url.UserPassword(l.UUID, l.Token)
		q.Set("congestion_control", "cubic")
		alpn := strings.TrimSpace(l.ALPN)
		if alpn == "" {
			alpn = "h3"
		}
		q.Set("alpn", alpn)
		if l.ServerName != "" {
			q.Set("sni", l.ServerName)
		}
		mode := strings.TrimSpace(l.UDPRelayMode)
		if mode == "" {
			mode = "native"
		}
		q.Set("udp_relay_mode", mode)
		if l.CertPin != "" {
			q.Set("pin", l.CertPin)
		}
		if l.Insecure || l.CertPin != "" {
			q.Set("allow_insecure", "1")
		}

	case AnyTLSScheme:
		user = url.User(l.Token)
		path = "/"
		if l.ServerName != "" {
			q.Set("sni", l.ServerName)
		}
		if l.CertPin != "" {
			q.Set("pin", l.CertPin)
		}
		if l.Insecure || l.CertPin != "" {
			q.Set("insecure", "1")
		}

	case SOCKS5Scheme:
		if l.Username != "" || l.Token != "" {
			user = url.UserPassword(l.Username, l.Token)
		}

	case HTTPScheme:
		if l.TLS {
			proto = HTTPSScheme
		}
		if l.Username != "" || l.Token != "" {
			user = url.UserPassword(l.Username, l.Token)
		}
		if l.TLS {
			if l.ServerName != "" {
				q.Set("sni", l.ServerName)
			}
			if l.CertPin != "" {
				q.Set("pin", l.CertPin)
			}
			if l.Insecure || l.CertPin != "" {
				q.Set("insecure", "1")
			}
		}
	}

	u := url.URL{
		Scheme:   proto,
		User:     user,
		Host:     net.JoinHostPort(l.Host, strconv.Itoa(l.Port)),
		Path:     path,
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	return u.String()
}

func decodeBase64String(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && utf8.Valid(b) {
			return string(b), true
		}
	}
	return "", false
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

func formatUUID(b [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func userAuthString(ui *url.Userinfo) string {
	if ui == nil {
		return ""
	}
	if pw, ok := ui.Password(); ok {
		return ui.Username() + ":" + pw
	}
	return ui.Username()
}

func Parse(raw string) (Link, error) {
	trimmed := strings.TrimSpace(raw)
	u, e := url.Parse(trimmed)
	if e != nil || u.Opaque != "" {
		return Link{}, errors.New("仅支持 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 链接")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case WarpScheme, VLESSScheme, Hy2Scheme, Hy2AltScheme, TUICScheme, AnyTLSScheme:
		if u.User == nil {
			return Link{}, errors.New("仅支持 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 链接")
		}
	case SOCKS5Scheme, SOCKSAltScheme, SOCKS5HScheme:
		// 兼容 v2rayN / Shadowrocket 常见格式：socks://base64(user:pass@host:port)#name 或 socks://base64(host:port)#name
		if u.User == nil && strings.TrimSpace(u.Port()) == "" && u.Hostname() != "" {
			if decoded, ok := decodeBase64String(u.Host); ok && strings.Contains(decoded, ":") {
				rebuilt := SOCKS5Scheme + "://" + decoded
				if u.RawQuery != "" {
					rebuilt += "?" + u.RawQuery
				}
				if u.Fragment != "" {
					rebuilt += "#" + url.PathEscape(u.Fragment)
				}
				if u2, err2 := url.Parse(rebuilt); err2 == nil {
					u = u2
					scheme = SOCKS5Scheme
				}
			}
		}
	case HTTPScheme, HTTPSScheme:
		if u.Path != "" && u.Path != "/" {
			return Link{}, errors.New("HTTP(S) 代理链接不应包含网页路径")
		}
	default:
		return Link{}, errors.New("仅支持 txwarp://、vless://、hysteria2://、tuic://、anytls://、socks5:// 或 http(s):// 链接")
	}
	portStr := strings.TrimSpace(u.Port())
	var port int
	if portStr == "" {
		if scheme == Hy2Scheme || scheme == Hy2AltScheme || scheme == AnyTLSScheme {
			port = 443
		}
	} else {
		port, e = strconv.Atoi(portStr)
	}
	if e != nil || port < 1 || port > 65535 {
		return Link{}, errors.New("分享链接的端口无效")
	}
	q := u.Query()
	l := Link{
		Name: u.Fragment,
		Host: u.Hostname(),
		Port: port,
	}
	if l.Host == "" || strings.ContainsAny(l.Host, ` /\@`) {
		return Link{}, errors.New("分享链接的服务器地址无效")
	}

	switch scheme {
	case WarpScheme:
		l.Token = u.User.Username()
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
		l.Token = u.User.Username()
		uidBytes, err := vless.ParseUUID(l.Token)
		if err != nil {
			return Link{}, errors.New("VLESS 分享链接的用户 UUID 无效")
		}
		l.Token = formatUUID(uidBytes)
		sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
		if sec != "reality" {
			return Link{}, errors.New("仅支持 security=reality 的 VLESS 分享链接")
		}
		netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
		if netType != "" && netType != "tcp" && netType != "raw" {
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

	case Hy2Scheme, Hy2AltScheme:
		l.Protocol = Hy2Scheme
		l.Token = userAuthString(u.User)
		if strings.TrimSpace(l.Token) == "" {
			return Link{}, errors.New("Hysteria 2 分享链接缺少认证密码")
		}
		l.ServerName = strings.TrimSpace(q.Get("sni"))
		if l.ServerName == "" && net.ParseIP(l.Host) == nil {
			l.ServerName = l.Host
		}
		if strings.ContainsAny(l.ServerName, ` /\@`) {
			return Link{}, errors.New("Hysteria 2 分享链接的 sni 无效")
		}
		rawPin := strings.TrimSpace(q.Get("pinSHA256"))
		if rawPin == "" {
			rawPin = strings.TrimSpace(q.Get("pin"))
		}
		if rawPin != "" {
			norm, err := config.NormalizePinSHA256(rawPin)
			if err != nil {
				return Link{}, err
			}
			l.CertPin = norm
		}
		l.Insecure = boolQuery(q, "insecure", "allow_insecure")
		if obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs"))); obfs != "" && obfs != "none" {
			if obfs != "salamander" {
				return Link{}, errors.New("不支持的 Hysteria 2 混淆类型")
			}
			l.Obfs = obfs
			l.ObfsPassword = q.Get("obfs-password")
			if l.ObfsPassword == "" {
				return Link{}, errors.New("Hysteria 2 Salamander 混淆缺少 obfs-password")
			}
		}
		if up := strings.TrimSpace(q.Get("upmbps")); up != "" {
			if v, err := strconv.Atoi(up); err == nil && v > 0 {
				l.UpMbps = v
			}
		}
		if down := strings.TrimSpace(q.Get("downmbps")); down != "" {
			if v, err := strconv.Atoi(down); err == nil && v > 0 {
				l.DownMbps = v
			}
		}

	case TUICScheme:
		l.Protocol = TUICScheme
		uidStr := u.User.Username()
		uidBytes, err := vless.ParseUUID(uidStr)
		if err != nil {
			return Link{}, errors.New("TUIC 分享链接的用户 UUID 无效")
		}
		l.UUID = formatUUID(uidBytes)
		pw, hasPw := u.User.Password()
		if !hasPw || strings.TrimSpace(pw) == "" {
			return Link{}, errors.New("TUIC 分享链接缺少密码")
		}
		l.Token = pw
		l.ServerName = strings.TrimSpace(q.Get("sni"))
		if l.ServerName == "" && net.ParseIP(l.Host) == nil {
			l.ServerName = l.Host
		}
		if strings.ContainsAny(l.ServerName, ` /\@`) {
			return Link{}, errors.New("TUIC 分享链接的 sni 无效")
		}
		l.ALPN = strings.TrimSpace(q.Get("alpn"))
		if l.ALPN == "" {
			l.ALPN = "h3"
		}
		mode := strings.ToLower(strings.TrimSpace(q.Get("udp_relay_mode")))
		if mode == "" {
			mode = "native"
		}
		if mode != "native" && mode != "quic" {
			return Link{}, errors.New("TUIC 分享链接的 udp_relay_mode 仅支持 native 或 quic")
		}
		l.UDPRelayMode = mode
		rawPin := strings.TrimSpace(q.Get("pin"))
		if rawPin == "" {
			rawPin = strings.TrimSpace(q.Get("pinSHA256"))
		}
		if rawPin != "" {
			norm, err := config.NormalizePinSHA256(rawPin)
			if err != nil {
				return Link{}, err
			}
			l.CertPin = norm
		}
		l.Insecure = boolQuery(q, "allow_insecure", "insecure")

	case AnyTLSScheme:
		l.Protocol = AnyTLSScheme
		l.Token = userAuthString(u.User)
		if strings.TrimSpace(l.Token) == "" {
			return Link{}, errors.New("AnyTLS 分享链接缺少认证密码")
		}
		l.ServerName = strings.TrimSpace(q.Get("sni"))
		if l.ServerName == "" && net.ParseIP(l.Host) == nil {
			l.ServerName = l.Host
		}
		if strings.ContainsAny(l.ServerName, ` /\@`) {
			return Link{}, errors.New("AnyTLS 分享链接的 sni 无效")
		}
		rawPin := strings.TrimSpace(q.Get("pin"))
		if rawPin == "" {
			rawPin = strings.TrimSpace(q.Get("pinSHA256"))
		}
		if rawPin != "" {
			norm, err := config.NormalizePinSHA256(rawPin)
			if err != nil {
				return Link{}, err
			}
			l.CertPin = norm
		}
		l.Insecure = boolQuery(q, "insecure", "allow_insecure")

	case SOCKS5Scheme, SOCKSAltScheme, SOCKS5HScheme:
		l.Protocol = SOCKS5Scheme
		if u.User != nil {
			uname := u.User.Username()
			pw, hasPw := u.User.Password()
			if !hasPw && scheme == SOCKSAltScheme && uname != "" {
				if decoded, ok := decodeBase64String(uname); ok && strings.Contains(decoded, ":") {
					parts := strings.SplitN(decoded, ":", 2)
					uname, pw, hasPw = parts[0], parts[1], true
				}
			}
			l.Username = uname
			if hasPw {
				l.Token = pw
			}
		}
		if len(l.Username) > 255 || len(l.Token) > 255 {
			return Link{}, errors.New("SOCKS5 用户名或密码过长（最多 255 字节）")
		}

	case HTTPScheme, HTTPSScheme:
		l.Protocol = HTTPScheme
		l.TLS = scheme == HTTPSScheme
		if u.User != nil {
			l.Username = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				l.Token = pw
			}
		}
		if l.TLS {
			l.ServerName = strings.TrimSpace(q.Get("sni"))
			if l.ServerName == "" && net.ParseIP(l.Host) == nil {
				l.ServerName = l.Host
			}
			if strings.ContainsAny(l.ServerName, ` /\@`) {
				return Link{}, errors.New("HTTPS 代理链接的 sni 无效")
			}
			rawPin := strings.TrimSpace(q.Get("pin"))
			if rawPin == "" {
				rawPin = strings.TrimSpace(q.Get("pinSHA256"))
			}
			if rawPin != "" {
				norm, err := config.NormalizePinSHA256(rawPin)
				if err != nil {
					return Link{}, err
				}
				l.CertPin = norm
			}
			l.Insecure = boolQuery(q, "insecure", "allow_insecure")
		}
	}

	if l.Name == "" {
		l.Name = l.Host
	}
	if r := []rune(l.Name); len(r) > 64 {
		l.Name = string(r[:64])
	}
	return l, nil
}

// Client 根据解析后的分享链接与本地防污染解析出的 ip 构造核心客户端配置。
func (l Link) Client(ip string) config.Client {
	proto := l.NormalizedProtocol()
	switch proto {
	case TUICScheme:
		sni := strings.TrimSpace(l.ServerName)
		if sni == "" && net.ParseIP(strings.TrimSpace(l.Host)) == nil {
			sni = strings.TrimSpace(l.Host)
		}
		return config.Client{
			Protocol:       TUICScheme,
			ServerName:     sni,
			ServerIP:       ip,
			TargetHost:     l.Host,
			Port:           l.Port,
			UUID:           l.UUID,
			Token:          l.Token,
			Transport:      TUICScheme,
			CertPin:        l.CertPin,
			Insecure:       l.Insecure,
			ALPN:           l.ALPN,
			UDPRelayMode:   l.UDPRelayMode,
			ConnectTimeout: 12,
			MaxConnections: 1024,
		}
	case SOCKS5Scheme:
		return config.Client{
			Protocol:       SOCKS5Scheme,
			ServerIP:       ip,
			TargetHost:     l.Host,
			Port:           l.Port,
			Username:       l.Username,
			Token:          l.Token,
			Transport:      SOCKS5Scheme,
			ConnectTimeout: 12,
			MaxConnections: 1024,
		}
	case HTTPScheme:
		sni := strings.TrimSpace(l.ServerName)
		if l.TLS && sni == "" && net.ParseIP(strings.TrimSpace(l.Host)) == nil {
			sni = strings.TrimSpace(l.Host)
		}
		return config.Client{
			Protocol:       HTTPScheme,
			ServerName:     sni,
			ServerIP:       ip,
			TargetHost:     l.Host,
			Port:           l.Port,
			Username:       l.Username,
			Token:          l.Token,
			Transport:      HTTPScheme,
			TLS:            l.TLS,
			CertPin:        l.CertPin,
			Insecure:       l.Insecure,
			ConnectTimeout: 12,
			MaxConnections: 1024,
		}
	case WarpScheme:
		return config.Client{
			Protocol:           WarpScheme,
			ServerName:         l.ServerName,
			ServerIP:           ip,
			TargetHost:         l.Host,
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
	case VLESSScheme:
		return config.Client{
			Protocol:           VLESSScheme,
			ServerName:         l.ServerName,
			ServerIP:           ip,
			TargetHost:         l.Host,
			Port:               l.Port,
			Token:              l.Token,
			Transport:          VLESSScheme,
			RealityPublicKey:   l.RealityPublicKey,
			RealityShortID:     l.RealityShortID,
			RealityFingerprint: l.RealityFingerprint,
			VLESSFlow:          l.VLESSFlow,
			ConnectTimeout:     12,
			MaxConnections:     1024,
		}
	case Hy2Scheme:
		sni := strings.TrimSpace(l.ServerName)
		if sni == "" && net.ParseIP(strings.TrimSpace(l.Host)) == nil {
			sni = strings.TrimSpace(l.Host)
		}
		return config.Client{
			Protocol:       Hy2Scheme,
			ServerName:     sni,
			ServerIP:       ip,
			TargetHost:     l.Host,
			Port:           l.Port,
			Token:          l.Token,
			Transport:      Hy2Scheme,
			CertPin:        l.CertPin,
			Insecure:       l.Insecure,
			Obfs:           l.Obfs,
			ObfsPassword:   l.ObfsPassword,
			UpMbps:         l.UpMbps,
			DownMbps:       l.DownMbps,
			ConnectTimeout: 12,
			MaxConnections: 1024,
		}
	default:
		sni := strings.TrimSpace(l.ServerName)
		if sni == "" && net.ParseIP(strings.TrimSpace(l.Host)) == nil {
			sni = strings.TrimSpace(l.Host)
		}
		return config.Client{
			Protocol:       AnyTLSScheme,
			ServerName:     sni,
			ServerIP:       ip,
			TargetHost:     l.Host,
			Port:           l.Port,
			Token:          l.Token,
			Transport:      AnyTLSScheme,
			CertPin:        l.CertPin,
			Insecure:       l.Insecure,
			ConnectTimeout: 12,
			MaxConnections: 1024,
		}
	}
}
