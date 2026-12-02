package lite

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"

	"github.com/674542449/tunnelx-lite/internal/config"
	"github.com/674542449/tunnelx-lite/internal/pki"
	"github.com/674542449/tunnelx-lite/internal/vless"
	"github.com/674542449/tunnelx-lite/internal/warp"
)

// Init creates a complete server identity (TXWarp + TCP Vision + iOS REALITY on one TCP port).
// It refuses to overwrite an existing one, because that would invalidate every share link in use.
func Init(d Dir, name string, port, panelPort int) (Config, string, error) {
	if _, e := os.Stat(d.Config()); e == nil {
		return Config{}, "", errors.New("已存在配置，拒绝覆盖：" + d.Config())
	}
	if e := os.MkdirAll(string(d), 0700); e != nil {
		return Config{}, "", e
	}
	warpPriv, _, e := warp.GenerateKeyPair()
	if e != nil {
		return Config{}, "", e
	}
	realityPriv, _, e := vless.GenerateRealityKeyPair()
	if e != nil {
		return Config{}, "", e
	}
	id := hex.EncodeToString([]byte(randomToken(6)))[:12]
	c := Config{
		Name:              name,
		Port:              port,
		WarpPrivateKey:    warpPriv,
		RealityEnabled:    boolPtr(true),
		RealityUUID:       vless.GenerateUUID(),
		RealityPrivateKey: realityPriv,
		RealityShortID:    vless.GenerateShortID(),
		RealitySNI:        vless.DefaultRealitySNI,
		PanelPort:         panelPort,
		PanelPath:         randomToken(9),
		Token:             NewToken(),
		InnerName:         "internal-" + id + ".arpa",
		PublicName:        "cloudflare-ech.com",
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
	cert, key, e := pki.SelfSigned([]string{c.InnerName, c.PublicName}, 20)
	if e != nil {
		return c, "", e
	}
	ech, _, e := pki.ECH(c.PublicName)
	if e != nil {
		return c, "", e
	}
	echJSON, _ := json.Marshal(ech)
	for path, data := range map[string][]byte{
		d.Cert(): cert,
		d.Key():  key,
		d.ECH():  echJSON,
	} {
		if e = writeFile(path, data); e != nil {
			return c, "", e
		}
	}
	return c, password, Save(d, c)
}

// EnsureWarpIdentity 为从旧版升级的节点自动生成 TXWarp 静态 X25519 密钥对，并清理废弃的旧版 UDP 遗留文件。
func EnsureWarpIdentity(d Dir, c *Config) (bool, error) {
	changed := false
	if c.WarpPrivateKey == "" {
		priv, _, err := warp.GenerateKeyPair()
		if err != nil {
			return false, err
		}
		c.WarpPrivateKey = priv
		changed = true
	}
	if c.PulsePort != 0 || c.PulseObfs != "" || c.PulseHopStart != 0 || c.PulseHopEnd != 0 {
		c.PulsePort, c.PulseObfs, c.PulseHopStart, c.PulseHopEnd = 0, "", 0, 0
		changed = true
	}
	_ = os.Remove(d.path("pulse-cert.pem"))
	_ = os.Remove(d.path("pulse-key.pem"))
	if changed {
		if err := Save(d, *c); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// EnsureRealityIdentity 为从旧版升级的节点自动补齐 VLESS + REALITY 密钥与 UUID（复用现有 TCP 端口，免开新端口）。
func EnsureRealityIdentity(d Dir, c *Config) (bool, error) {
	changed := false
	if c.RealityEnabled == nil {
		c.RealityEnabled = boolPtr(true)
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
	if changed {
		if err := Save(d, *c); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// Identity is what every share link of this server carries besides the host.
type Identity struct {
	ECHConfig string // standard base64 ECHConfigList
	CertPin   string
}

func readCertPin(path string) (string, error) {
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
	return config.CertPin(cert), nil
}

func LoadIdentity(d Dir) (Identity, error) {
	certPin, e := readCertPin(d.Cert())
	if e != nil {
		return Identity{}, e
	}
	var key config.ECHKey
	if e = config.Read(d.ECH(), &key); e != nil {
		return Identity{}, e
	}
	list := binary.BigEndian.AppendUint16(nil, uint16(len(key.Config)))
	list = append(list, key.Config...)
	return Identity{
		ECHConfig: base64.StdEncoding.EncodeToString(list),
		CertPin:   certPin,
	}, nil
}
