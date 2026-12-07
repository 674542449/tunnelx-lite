package lite

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

// InitPorts 指定初始化时各协议及管理面板端口号（0 表示自动探测可用不冲突端口）。
type InitPorts struct {
	WarpPort   int
	VLESSPort  int // 为 0 时优先尝试 443，被占用则随机分配
	Hy2Port    int
	TUICPort   int
	AnyTLSPort int
	PanelPort  int
	Inbound    string
}

// PickFreePort 按协议类型（"tcp"/"tcp4"/"tcp6" 或 "udp"/"udp4"/"udp6"）尝试优先端口（若非 0 且未冲突），否则探测 10000..60000 的空闲端口。
func PickFreePort(network string, prefer int, used map[int]bool) int {
	isUDP := strings.HasPrefix(network, "udp")
	netName := network
	switch network {
	case "", "tcp":
		netName = "tcp"
	case "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		if isUDP {
			netName = "udp"
		} else {
			netName = "tcp"
		}
	}
	tryBind := func(p int) bool {
		if p < 1 || p > 65535 || used[p] {
			return false
		}
		addr := ":" + strconv.Itoa(p)
		if isUDP {
			pc, err := net.ListenPacket(netName, addr)
			if err != nil {
				return false
			}
			_ = pc.Close()
			return true
		}
		ln, err := net.Listen(netName, addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
		return true
	}

	if prefer > 0 && tryBind(prefer) {
		used[prefer] = true
		return prefer
	}

	for i := 0; i < 64; i++ {
		var p int
		if isUDP {
			pc, err := net.ListenPacket(netName, ":0")
			if err != nil {
				break
			}
			p = pc.LocalAddr().(*net.UDPAddr).Port
			_ = pc.Close()
		} else {
			ln, err := net.Listen(netName, ":0")
			if err != nil {
				break
			}
			p = ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
		}
		if p >= 10000 && p <= 60000 && !used[p] {
			used[p] = true
			return p
		}
	}

	for p := 20000 + int(time.Now().UnixNano()%20000); p < 60000; p++ {
		if tryBind(p) {
			used[p] = true
			return p
		}
	}
	return 0
}

// Init 初始化包含 5 种独立端口协议（TXWarp、VLESS+REALITY、Hysteria 2、TUIC v5、AnyTLS）的完整服务端配置与凭据。
func Init(d Dir, name string, ports InitPorts) (Config, string, error) {
	if _, e := os.Stat(d.Config()); e == nil {
		return Config{}, "", errors.New("已存在配置，拒绝覆盖：" + d.Config())
	}
	if e := os.MkdirAll(string(d), 0700); e != nil {
		return Config{}, "", e
	}

	used := map[int]bool{}
	for _, p := range []int{ports.PanelPort, ports.WarpPort, ports.VLESSPort, ports.Hy2Port, ports.TUICPort, ports.AnyTLSPort} {
		if p > 0 {
			if used[p] {
				return Config{}, "", errors.New("初始化指定的端口存在重复")
			}
			used[p] = true
		}
	}
	tcpNet, udpNet := "tcp", "udp"
	switch ports.Inbound {
	case "ipv4":
		tcpNet, udpNet = "tcp4", "udp4"
	case "ipv6":
		tcpNet, udpNet = "tcp6", "udp6"
	}
	if ports.PanelPort == 0 {
		ports.PanelPort = PickFreePort(tcpNet, 0, used)
	}
	if ports.VLESSPort == 0 {
		ports.VLESSPort = PickFreePort(tcpNet, 443, used)
	}
	if ports.WarpPort == 0 {
		ports.WarpPort = PickFreePort(tcpNet, 0, used)
	}
	if ports.Hy2Port == 0 {
		ports.Hy2Port = PickFreePort(udpNet, 0, used)
	}
	if ports.TUICPort == 0 {
		ports.TUICPort = PickFreePort(udpNet, 0, used)
	}
	if ports.AnyTLSPort == 0 {
		ports.AnyTLSPort = PickFreePort(tcpNet, 0, used)
	}

	warpPriv, _, e := warp.GenerateKeyPair()
	if e != nil {
		return Config{}, "", e
	}
	realityPriv, _, e := vless.GenerateRealityKeyPair()
	if e != nil {
		return Config{}, "", e
	}

	c := Config{
		Name:              name,
		WarpEnabled:       boolPtr(true),
		Port:              ports.WarpPort,
		WarpPrivateKey:    warpPriv,
		Token:             NewToken(),
		RealityEnabled:    boolPtr(true),
		VLESSPort:         ports.VLESSPort,
		RealityUUID:       vless.GenerateUUID(),
		RealityPrivateKey: realityPriv,
		RealityShortID:    vless.GenerateShortID(),
		RealitySNI:        vless.DefaultRealitySNI,
		Hy2Enabled:        boolPtr(true),
		Hy2Port:           ports.Hy2Port,
		Hy2Password:       randomToken(18),
		Hy2Obfs:           "",
		Hy2ObfsPassword:   "",
		TUICEnabled:       boolPtr(true),
		TUICPort:          ports.TUICPort,
		TUICUUID:          vless.GenerateUUID(),
		TUICPassword:      randomToken(18),
		AnyTLSEnabled:     boolPtr(true),
		AnyTLSPort:        ports.AnyTLSPort,
		AnyTLSPassword:    randomToken(18),
		TLSSNI:            DefaultTLSSNI,
		PanelPort:         ports.PanelPort,
		PanelPath:         randomToken(9),
		SubToken:          randomToken(24),
		OutboundIP:        "ipv4",
	}
	password := randomToken(12)
	hash, e := HashPassword(password)
	if e != nil {
		return c, "", e
	}
	c.PanelHash = hash
	if e = c.Validate(); e != nil {
		return c, "", e
	}

	if err := IssueSelfSignedCert(d, c.EffectiveTLSSNI()); err != nil {
		return c, "", err
	}
	return c, password, Save(d, c)
}

// IssueSelfSignedCert 为 Hy2 / TUIC / AnyTLS 与管理面板签发指定 SNI 的 20 年自签名 ECDSA P-256 证书。
func IssueSelfSignedCert(d Dir, sni string) error {
	if sni == "" {
		sni = DefaultTLSSNI
	}
	cert, key, err := pki.SelfSigned([]string{sni}, 20)
	if err != nil {
		return err
	}
	if err := writeFile(d.Cert(), cert); err != nil {
		return err
	}
	return writeFile(d.Key(), key)
}

func certMatchesSNI(d Dir, sni string) bool {
	if _, err := tls.LoadX509KeyPair(d.Cert(), d.Key()); err != nil {
		return false
	}
	b, err := os.ReadFile(d.Cert())
	if err != nil {
		return false
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, sni) {
			return true
		}
	}
	return false
}

// EnsureMultiProtocolIdentity 在从旧版升级时自动补齐全部 5 个协议的独立端口、密钥、UUID、密码及自签名证书。
func EnsureMultiProtocolIdentity(d Dir, c *Config) (bool, error) {
	changed := false
	used := map[int]bool{}
	for _, p := range []int{c.PanelPort, c.Port, c.VLESSPort, c.Hy2Port, c.TUICPort, c.AnyTLSPort} {
		if p > 0 {
			used[p] = true
		}
	}

	if c.WarpEnabled == nil {
		c.WarpEnabled = boolPtr(true)
		changed = true
	}
	if c.WarpPrivateKey == "" {
		priv, _, err := warp.GenerateKeyPair()
		if err != nil {
			return false, err
		}
		c.WarpPrivateKey = priv
		changed = true
	}

	if c.RealityEnabled == nil {
		c.RealityEnabled = boolPtr(true)
		changed = true
	}
	if c.VLESSPort == 0 {
		c.VLESSPort = PickFreePort("tcp", 443, used)
		changed = true
	}
	if c.RealityUUID == "" {
		c.RealityUUID = vless.GenerateUUID()
		changed = true
	}
	if c.RealityPrivateKey == "" {
		priv, _, err := vless.GenerateRealityKeyPair()
		if err != nil {
			return false, err
		}
		c.RealityPrivateKey = priv
		changed = true
	}
	if c.RealityShortID == "" {
		c.RealityShortID = vless.GenerateShortID()
		changed = true
	}
	if c.RealitySNI == "" {
		c.RealitySNI = vless.DefaultRealitySNI
		changed = true
	}

	if c.Hy2Enabled == nil {
		c.Hy2Enabled = boolPtr(true)
		changed = true
	}
	if c.Hy2Port == 0 {
		c.Hy2Port = PickFreePort("udp", 0, used)
		changed = true
	}
	if strings.TrimSpace(c.Hy2Password) == "" {
		c.Hy2Password = randomToken(18)
		changed = true
	}

	if c.TUICEnabled == nil {
		c.TUICEnabled = boolPtr(true)
		changed = true
	}
	if c.TUICPort == 0 {
		c.TUICPort = PickFreePort("udp", 0, used)
		changed = true
	}
	if c.TUICUUID == "" {
		c.TUICUUID = vless.GenerateUUID()
		changed = true
	}
	if strings.TrimSpace(c.TUICPassword) == "" {
		c.TUICPassword = randomToken(18)
		changed = true
	}

	if c.AnyTLSEnabled == nil {
		c.AnyTLSEnabled = boolPtr(true)
		changed = true
	}
	if c.AnyTLSPort == 0 {
		c.AnyTLSPort = PickFreePort("tcp", 0, used)
		changed = true
	}
	if strings.TrimSpace(c.AnyTLSPassword) == "" {
		c.AnyTLSPassword = randomToken(18)
		changed = true
	}

	if strings.TrimSpace(c.TLSSNI) == "" {
		c.TLSSNI = DefaultTLSSNI
		changed = true
	}
	if strings.TrimSpace(c.SubToken) == "" {
		c.SubToken = randomToken(24)
		changed = true
	}
	if !certMatchesSNI(d, c.EffectiveTLSSNI()) {
		if err := IssueSelfSignedCert(d, c.EffectiveTLSSNI()); err != nil {
			return false, err
		}
	}

	// 清理已废弃的旧版 ECH/Pulse/InnerName 字段与文件
	if c.InnerName != "" || c.PublicName != "" || c.PulsePort != 0 || c.PulseObfs != "" || c.PulseHopStart != 0 || c.PulseHopEnd != 0 {
		c.InnerName, c.PublicName = "", ""
		c.PulsePort, c.PulseObfs, c.PulseHopStart, c.PulseHopEnd = 0, "", 0, 0
		changed = true
	}
	_ = os.Remove(d.path("ech.json"))
	_ = os.Remove(d.path("pulse-cert.pem"))
	_ = os.Remove(d.path("pulse-key.pem"))

	if changed {
		if err := Save(d, *c); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// Identity 包含服务端所有非宿主类的证书身份指纹。
type Identity struct {
	CertPinHex string // 叶子证书 DER 原文 64 位小写 hex SHA-256 指纹
}

func readCertPinHex(path string) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", errors.New("证书文件无效")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return "", e
	}
	return config.CertPinSHA256(cert), nil
}

func LoadIdentity(d Dir) (Identity, error) {
	pinHex, e := readCertPinHex(d.Cert())
	if e != nil {
		return Identity{}, e
	}
	return Identity{CertPinHex: pinHex}, nil
}
