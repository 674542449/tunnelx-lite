// Package lite 维护独立多协议服务器：五协议独立端口运行 + Web 管理面板。
package lite

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

const (
	Version        = "v0.9.2"
	DefaultTLSSNI  = "bing.com"
)

type Config struct {
	Name string `json:"name"`

	// 1. TXWarp（独立 TCP 端口，支持可选外层 REALITY）
	WarpEnabled    *bool  `json:"warp_enabled,omitempty"`
	Port           int    `json:"port"` // 沿用 port 字段存储 TXWarp TCP 端口以兼容平滑升级
	WarpPrivateKey string `json:"warp_private_key,omitempty"`
	Token          string `json:"token"`

	// 2. VLESS + REALITY + Vision（独立 TCP 端口）
	RealityEnabled    *bool  `json:"reality_enabled,omitempty"`
	VLESSPort         int    `json:"vless_port,omitempty"`
	RealityUUID       string `json:"reality_uuid,omitempty"`
	RealityPrivateKey string `json:"reality_private_key,omitempty"`
	RealityShortID    string `json:"reality_short_id,omitempty"`
	RealitySNI        string `json:"reality_sni,omitempty"`

	// 3. Hysteria 2（独立 UDP 端口）
	Hy2Enabled      *bool  `json:"hy2_enabled,omitempty"`
	Hy2Port         int    `json:"hy2_port,omitempty"`
	Hy2Password     string `json:"hy2_password,omitempty"`
	Hy2Obfs         string `json:"hy2_obfs,omitempty"`
	Hy2ObfsPassword string `json:"hy2_obfs_password,omitempty"`

	// 4. TUIC v5（独立 UDP 端口）
	TUICEnabled  *bool  `json:"tuic_enabled,omitempty"`
	TUICPort     int    `json:"tuic_port,omitempty"`
	TUICUUID     string `json:"tuic_uuid,omitempty"`
	TUICPassword string `json:"tuic_password,omitempty"`

	// 5. AnyTLS（独立 TCP 端口）
	AnyTLSEnabled  *bool  `json:"anytls_enabled,omitempty"`
	AnyTLSPort     int    `json:"anytls_port,omitempty"`
	AnyTLSPassword string `json:"anytls_password,omitempty"`

	// 共享自签名 TLS 证书 SNI（Hy2 / TUIC / AnyTLS 共用）
	TLSSNI string `json:"tls_sni,omitempty"`

	// 管理面板与网络公共设置
	PanelPort      int      `json:"panel_port"`
	PanelPath      string   `json:"panel_path"`
	PanelHash      string   `json:"panel_password_hash"`
	SubToken       string   `json:"sub_token,omitempty"`
	Hosts          []string `json:"hosts,omitempty"`
	Inbound        string   `json:"inbound,omitempty"` // "", "ipv4" 或 "ipv6"
	OutboundIP     string   `json:"outbound_ip,omitempty"`
	BandwidthLimit int64    `json:"bandwidth_limit_bytes,omitempty"`

	// 旧版遗留字段：仅用于兼容反序列化旧 config.json，Save 时自动清理
	InnerName     string `json:"inner_name,omitempty"`
	PublicName    string `json:"public_name,omitempty"`
	NoQUIC        bool   `json:"no_quic,omitempty"`
	PulsePort     int    `json:"pulse_port,omitempty"`
	PulseObfs     string `json:"pulse_obfs,omitempty"`
	PulseHopStart int    `json:"pulse_hop_start,omitempty"`
	PulseHopEnd   int    `json:"pulse_hop_end,omitempty"`
}

// Dir 保存 config.json、自签名证书及流量统计文件。
type Dir string

func (d Dir) path(name string) string { return filepath.Join(string(d), name) }
func (d Dir) Config() string          { return d.path("config.json") }
func (d Dir) Cert() string            { return d.path("cert.pem") }
func (d Dir) Key() string             { return d.path("key.pem") }
func (d Dir) Traffic() string         { return d.path("traffic.json") }

func boolPtr(v bool) *bool { return &v }

func (c Config) IsWarpEnabled() bool {
	if c.WarpEnabled != nil && !*c.WarpEnabled {
		return false
	}
	return c.Port > 0 && c.WarpPrivateKey != "" && config.TokenValid(c.Token)
}

func (c Config) IsRealityEnabled() bool { return c.IsVLESSEnabled() }

func (c Config) IsVLESSEnabled() bool {
	if c.RealityEnabled != nil && !*c.RealityEnabled {
		return false
	}
	return c.VLESSPort > 0 && c.RealityUUID != "" && c.RealityPrivateKey != "" && c.RealitySNI != ""
}

func (c Config) IsHy2Enabled() bool {
	if c.Hy2Enabled != nil && !*c.Hy2Enabled {
		return false
	}
	return c.Hy2Port > 0 && strings.TrimSpace(c.Hy2Password) != ""
}

func (c Config) IsTUICEnabled() bool {
	if c.TUICEnabled != nil && !*c.TUICEnabled {
		return false
	}
	return c.TUICPort > 0 && config.UUIDValid(c.TUICUUID) && strings.TrimSpace(c.TUICPassword) != ""
}

func (c Config) IsAnyTLSEnabled() bool {
	if c.AnyTLSEnabled != nil && !*c.AnyTLSEnabled {
		return false
	}
	return c.AnyTLSPort > 0 && strings.TrimSpace(c.AnyTLSPassword) != ""
}

// EffectiveTLSSNI 返回自签名证书 SAN 域名，留空时回退默认 bing.com。
func (c Config) EffectiveTLSSNI() string {
	if s := strings.TrimSpace(c.TLSSNI); s != "" {
		return s
	}
	return DefaultTLSSNI
}

func (c *Config) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || utf8.RuneCountInString(c.Name) > 48 || strings.ContainsAny(c.Name, "#\r\n") {
		return errors.New("名称需要 1 到 48 个字符，且不能包含 #")
	}
	if c.PanelPort < 1 || c.PanelPort > 65535 {
		return errors.New("管理面板端口需在 1–65535 之间")
	}

	warpOn := (c.WarpEnabled != nil && *c.WarpEnabled) || (c.WarpEnabled == nil && c.Port > 0)
	vlessOn := (c.RealityEnabled != nil && *c.RealityEnabled) || (c.RealityEnabled == nil && c.VLESSPort > 0)
	hy2On := (c.Hy2Enabled != nil && *c.Hy2Enabled) || (c.Hy2Enabled == nil && c.Hy2Port > 0)
	tuicOn := (c.TUICEnabled != nil && *c.TUICEnabled) || (c.TUICEnabled == nil && c.TUICPort > 0)
	anytlsOn := (c.AnyTLSEnabled != nil && *c.AnyTLSEnabled) || (c.AnyTLSEnabled == nil && c.AnyTLSPort > 0)

	// 检查面板及所有已启用协议端口在 1..65535 且两两互不重复；已停用协议允许端口为 0 且不参与冲突校验
	used := map[int]string{c.PanelPort: "管理面板"}
	checkPort := func(label string, p int, enabled bool) error {
		if !enabled {
			return nil
		}
		if p < 1 || p > 65535 {
			return errors.New(label + " 端口必须为 1–65535")
		}
		if prev, dup := used[p]; dup {
			return fmt.Errorf("%s 端口（%d）与 %s 冲突，每个服务必须使用不同端口", label, p, prev)
		}
		used[p] = label
		return nil
	}

	if err := checkPort("TXWarp", c.Port, warpOn); err != nil {
		return err
	}
	if err := checkPort("VLESS + REALITY", c.VLESSPort, vlessOn); err != nil {
		return err
	}
	if err := checkPort("Hysteria 2", c.Hy2Port, hy2On); err != nil {
		return err
	}
	if err := checkPort("TUIC v5", c.TUICPort, tuicOn); err != nil {
		return err
	}
	if err := checkPort("AnyTLS", c.AnyTLSPort, anytlsOn); err != nil {
		return err
	}

	if !warpOn && !vlessOn && !hy2On && !tuicOn && !anytlsOn {
		return errors.New("至少需要启用一个代理协议")
	}
	if c.WarpEnabled != nil && *c.WarpEnabled && strings.TrimSpace(c.WarpPrivateKey) == "" {
		return errors.New("启用 TXWarp 必须配置私钥")
	}
	if c.RealityEnabled != nil && *c.RealityEnabled {
		if !config.UUIDValid(c.RealityUUID) || strings.TrimSpace(c.RealityPrivateKey) == "" || strings.TrimSpace(c.RealitySNI) == "" {
			return errors.New("启用 VLESS + REALITY 必须配置完整的 UUID、私钥与目标 SNI")
		}
	}
	if c.Hy2Enabled != nil && *c.Hy2Enabled && strings.TrimSpace(c.Hy2Password) == "" {
		return errors.New("启用 Hysteria 2 必须配置密码")
	}
	if c.TUICEnabled != nil && *c.TUICEnabled && (!config.UUIDValid(c.TUICUUID) || strings.TrimSpace(c.TUICPassword) == "") {
		return errors.New("启用 TUIC v5 必须配置 UUID 与密码")
	}
	if c.AnyTLSEnabled != nil && *c.AnyTLSEnabled && strings.TrimSpace(c.AnyTLSPassword) == "" {
		return errors.New("启用 AnyTLS 必须配置密码")
	}

	if c.WarpPrivateKey != "" {
		if _, err := warp.PublicKeyFromPrivate(c.WarpPrivateKey); err != nil {
			return errors.New("TXWarp 私钥无效")
		}
	}
	if !config.TokenValid(c.Token) {
		return errors.New("TXWarp 密钥无效")
	}
	if c.RealityUUID != "" {
		if _, err := vless.ParseUUID(c.RealityUUID); err != nil {
			return err
		}
	}
	if c.RealityPrivateKey != "" {
		if _, err := vless.ParseRealityPrivateKey(c.RealityPrivateKey); err != nil {
			return err
		}
	}
	if c.RealityShortID != "" {
		if _, err := vless.ParseShortID(c.RealityShortID); err != nil {
			return err
		}
	}
	if c.RealitySNI != "" {
		norm, err := vless.NormalizeSNI(c.RealitySNI)
		if err != nil {
			return err
		}
		c.RealitySNI = norm
	}
	if c.Hy2Obfs != "" && c.Hy2Obfs != "salamander" {
		return errors.New("Hysteria 2 混淆仅支持关闭或 salamander")
	}
	if c.Hy2Obfs == "salamander" && strings.TrimSpace(c.Hy2ObfsPassword) == "" {
		return errors.New("启用 Hysteria 2 Salamander 混淆必须提供混淆密码")
	}
	if c.TUICUUID != "" {
		if _, err := vless.ParseUUID(c.TUICUUID); err != nil {
			return errors.New("TUIC v5 UUID 无效")
		}
	}
	if strings.TrimSpace(c.TLSSNI) != "" {
		norm, err := vless.NormalizeSNI(c.TLSSNI)
		if err != nil {
			return errors.New("TLS 证书伪装域名无效：" + err.Error())
		}
		c.TLSSNI = norm
	}

	if len(c.PanelPath) < 8 || strings.ContainsAny(c.PanelPath, "/?#% ") {
		return errors.New("面板路径无效")
	}
	if c.SubToken != "" && (len(c.SubToken) < 16 || strings.ContainsAny(c.SubToken, "/?#% ")) {
		return errors.New("订阅令牌无效")
	}
	if len(c.Hosts) > 4 {
		return errors.New("自定义分享地址最多 4 个")
	}
	for i, h := range c.Hosts {
		h = strings.Trim(strings.TrimSpace(h), "[]")
		if h == "" || len(h) > 253 || strings.ContainsAny(h, " /\\@?#") {
			return errors.New("自定义分享地址无效：" + h)
		}
		if strings.Contains(h, ":") && net.ParseIP(h) == nil {
			return errors.New("自定义分享地址不应包含端口：" + h)
		}
		c.Hosts[i] = h
	}
	switch c.Inbound {
	case "", "ipv4", "ipv6":
	default:
		return errors.New("入站方式无效")
	}
	switch c.OutboundIP {
	case "", "ipv4":
		c.OutboundIP = "ipv4"
	default:
		return errors.New("出站连接策略仅支持 IPv4")
	}
	if c.BandwidthLimit != 0 && (c.BandwidthLimit < 1024 || c.BandwidthLimit > 1<<30) {
		return errors.New("带宽限速须为 0（不限速）或 0.01–8589 Mbps")
	}
	return nil
}

func Load(d Dir) (Config, error) {
	var c Config
	if e := config.Read(d.Config(), &c); e != nil {
		return c, e
	}
	c.OutboundIP = "ipv4"
	if e := c.Validate(); e != nil {
		return c, e
	}
	return c, nil
}

// LoadRaw 在保留合法基础字段校验前读取磁盘 JSON，专供升级迁移流程补全缺失新协议端口后统一 Validate/Save。
func LoadRaw(d Dir) (Config, error) {
	var c Config
	if e := config.Read(d.Config(), &c); e != nil {
		return c, e
	}
	c.OutboundIP = "ipv4"
	return c, nil
}

func Save(d Dir, c Config) error {
	c.InnerName, c.PublicName = "", ""
	c.NoQUIC = false
	c.PulsePort, c.PulseObfs, c.PulseHopStart, c.PulseHopEnd = 0, "", 0, 0
	c.OutboundIP = "ipv4"
	if e := c.Validate(); e != nil {
		return e
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return writeFile(d.Config(), append(b, '\n'))
}

// Server 根据五协议各自开关与独立端口构造内核 config.Server。
func (c Config) Server(d Dir) config.Server {
	srv := config.Server{
		CertFile:       d.Cert(),
		KeyFile:        d.Key(),
		Network:        map[string]string{"ipv4": "tcp4", "ipv6": "tcp6"}[c.Inbound],
		OutboundIP:     "ipv4",
		BandwidthLimit: c.BandwidthLimit,
		MaxConnections: 2048,
		DNSCacheTTL:    300,
	}
	if c.IsWarpEnabled() {
		srv.WarpListen = ":" + strconv.Itoa(c.Port)
		srv.WarpPrivateKey = c.WarpPrivateKey
		srv.Tokens = []string{c.Token}
		// 若 REALITY 密钥与 SNI 就绪，始终允许 TXWarp 在自身独立端口启用外层 REALITY
		if c.RealityPrivateKey != "" && c.RealitySNI != "" {
			srv.RealityPrivateKey = c.RealityPrivateKey
			srv.RealityShortID = c.RealityShortID
			srv.RealityDest = net.JoinHostPort(c.RealitySNI, "443")
			srv.RealityNames = []string{c.RealitySNI}
		}
	}
	if c.IsVLESSEnabled() {
		srv.VLESSListen = ":" + strconv.Itoa(c.VLESSPort)
		srv.RealityUUID = c.RealityUUID
		srv.RealityPrivateKey = c.RealityPrivateKey
		srv.RealityShortID = c.RealityShortID
		srv.RealityDest = net.JoinHostPort(c.RealitySNI, "443")
		srv.RealityNames = []string{c.RealitySNI}
	}
	if c.IsHy2Enabled() {
		srv.Hy2Listen = ":" + strconv.Itoa(c.Hy2Port)
		srv.Hy2Password = c.Hy2Password
		srv.Hy2Obfs = c.Hy2Obfs
		srv.Hy2ObfsPassword = c.Hy2ObfsPassword
	}
	if c.IsTUICEnabled() {
		srv.TUICListen = ":" + strconv.Itoa(c.TUICPort)
		srv.TUICUUID = c.TUICUUID
		srv.TUICPassword = c.TUICPassword
	}
	if c.IsAnyTLSEnabled() {
		srv.AnyTLSListen = ":" + strconv.Itoa(c.AnyTLSPort)
		srv.AnyTLSPassword = c.AnyTLSPassword
	}
	return srv
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func NewToken() string { return randomToken(32) }

const passwordRounds = 200000

func HashPassword(p string) (string, error) {
	if len(p) < 8 || len(p) > 128 {
		return "", errors.New("面板密码需要 8 到 128 个字符")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, e := pbkdf2.Key(sha256.New, p, salt, passwordRounds, 32)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordRounds, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func CheckPassword(hash, p string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	rounds, e := strconv.Atoi(parts[1])
	salt, e1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, e2 := base64.RawStdEncoding.DecodeString(parts[3])
	if e != nil || e1 != nil || e2 != nil || rounds < 1000 || rounds > 10_000_000 {
		return false
	}
	got, e := pbkdf2.Key(sha256.New, p, salt, rounds, len(want))
	return e == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func writeFile(path string, data []byte) error {
	tmp, e := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	if _, e = tmp.Write(data); e == nil {
		e = tmp.Sync()
	}
	if c := tmp.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = os.Chmod(tmp.Name(), 0600); e != nil {
		return e
	}
	matchOwner(tmp.Name(), filepath.Dir(path))
	return os.Rename(tmp.Name(), path)
}
