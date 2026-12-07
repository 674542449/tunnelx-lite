package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const Version = "1"

type Client struct {
	Protocol           string `json:"protocol,omitempty"` // "" / "txlite"、"txwarp" 或 "vless"
	ServerName         string `json:"server_name"`
	ServerIP           string `json:"server_ip"`
	Port               int    `json:"port"`
	Token              string `json:"token"`
	Transport          string `json:"transport"`
	Privacy            string `json:"privacy"`
	ECHConfig          string `json:"ech_config,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
	CertPin            string `json:"cert_pin,omitempty"`
	WarpPublicKey      string `json:"warp_public_key,omitempty"`
	RealityPublicKey   string `json:"reality_public_key,omitempty"`
	RealityShortID     string `json:"reality_short_id,omitempty"`
	RealityFingerprint string `json:"reality_fingerprint,omitempty"`
	VLESSFlow          string `json:"vless_flow,omitempty"`
	SOCKSListen        string `json:"socks_listen"`
	HTTPListen     string `json:"http_listen"`
	WebListen      string `json:"web_listen"`
	MaxConnections int    `json:"max_connections"`
	ConnectTimeout int    `json:"connect_timeout_seconds"`
	H2Connections  int    `json:"h2_connections,omitempty"`
	H2ReadIdle     int    `json:"h2_read_idle_seconds,omitempty"`
	H2PingTimeout  int    `json:"h2_ping_timeout_seconds,omitempty"`
	H2MaxAge       int    `json:"h2_max_age_seconds,omitempty"`
	H2RetryNew     bool   `json:"h2_retry_new_connection,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
}
type Server struct {
	ManagedOnly           bool                `json:"managed_only,omitempty"`
	Listen                string              `json:"listen"`
	CertFile              string              `json:"cert_file"`
	KeyFile               string              `json:"key_file"`
	ECHKeyFile            string              `json:"ech_key_file,omitempty"`
	InnerName             string              `json:"inner_name,omitempty"`
	InnerCertFile         string              `json:"inner_cert_file,omitempty"`
	InnerKeyFile          string              `json:"inner_key_file,omitempty"`
	WarpPrivateKey        string              `json:"warp_private_key,omitempty"`
	RealityUUID           string              `json:"reality_uuid,omitempty"`
	RealityPrivateKey     string              `json:"reality_private_key,omitempty"`
	RealityShortID        string              `json:"reality_short_id,omitempty"`
	RealityDest           string              `json:"reality_dest,omitempty"`
	RealityNames          []string            `json:"reality_names,omitempty"`
	Tokens                []string            `json:"tokens"`
	PublicDir             string              `json:"public_dir,omitempty"`
	AllowedPrivateTargets []string            `json:"allowed_private_targets,omitempty"`
	PreferredTargetIPs    map[string][]string `json:"preferred_target_ips,omitempty"`
	MaxConnections        int                 `json:"max_connections"`
	DialTimeout           int                 `json:"dial_timeout_seconds"`
	IdleTimeout           int                 `json:"idle_timeout_seconds"`
	MaxLifetime           int                 `json:"max_lifetime_seconds,omitempty"`
	BandwidthLimit        int64               `json:"bandwidth_limit_bytes,omitempty"`
	DNSCacheTTL           int                 `json:"dns_cache_ttl_seconds,omitempty"`
	AccessLog             string              `json:"access_log,omitempty"`
	OutboundIP            string              `json:"outbound_ip,omitempty"`
	Network               string              `json:"network,omitempty"` // "", "tcp4" or "tcp6": inbound address family
}
type ECHKey struct {
	Config     []byte `json:"config"`
	PrivateKey []byte `json:"private_key"`
}

func Read(path string, dst any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(dst); e != nil {
		return fmt.Errorf("configuration: %w", e)
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return errors.New("configuration must contain one JSON object")
	}
	return nil
}
func Resolve(base, name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(filepath.Dir(base), name)
}
func TokenValid(t string) bool {
	b, e := base64.RawURLEncoding.DecodeString(t)
	return e == nil && len(b) >= 32 && len(b) <= 64
}

// UUIDValid 校验是否为 32 位十六进制标准 UUID（允许连字符）。
func UUIDValid(s string) bool {
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return false
	}
	_, err := hex.DecodeString(clean)
	return err == nil
}

func decode32ByteKey(s string) bool {
	s = strings.TrimSpace(s)
	for _, dec := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := dec.DecodeString(s); err == nil {
			return len(b) == 32
		}
	}
	return false
}

func (c *Client) Validate() error {
	if c.DeviceID != "" {
		b, e := hex.DecodeString(c.DeviceID)
		if e != nil || len(b) != 16 {
			return errors.New("device_id must be 16-byte hex")
		}
	}
	if c.Protocol == "txwarp" {
		c.Transport = "warp"
	} else if c.Protocol == "vless" {
		c.Transport = "vless"
	}
	if c.Transport == "" {
		c.Transport = "h2"
	}
	// "warp" uses the custom TXWarp binary encrypted multi-stripe TCP protocol;
	// "vless" uses standard VLESS + REALITY + xtls-rprx-vision over TCP;
	// "tcp" opens a dedicated TLS 1.3 TCP tunnel per flow (Vision zero-copy);
	// "h2" multiplexes streams over pooled HTTP/2 over TCP connections.
	if c.Transport != "tcp" && c.Transport != "h2" && c.Transport != "warp" && c.Transport != "vless" {
		return errors.New("transport must be tcp, h2, warp or vless")
	}
	if net.ParseIP(c.ServerIP) == nil {
		return errors.New("server_ip must be a literal bootstrap IP; no local DNS lookup")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("invalid server port")
	}
	if c.Transport == "warp" {
		if !TokenValid(c.Token) {
			return errors.New("invalid server token")
		}
		pk, err := base64.RawURLEncoding.DecodeString(c.WarpPublicKey)
		if err != nil || len(pk) != 32 {
			return errors.New("warp transport requires a valid 32-byte warp_public_key")
		}
		if c.RealityPublicKey != "" {
			if !decode32ByteKey(c.RealityPublicKey) {
				return errors.New("warp transport requires a valid 32-byte reality_public_key")
			}
			if c.ServerName == "" || strings.ContainsAny(c.ServerName, " /\\:@") {
				return errors.New("warp reality mode requires a valid server_name")
			}
			if sid := strings.TrimSpace(c.RealityShortID); sid != "" {
				if len(sid) > 16 || len(sid)%2 != 0 {
					return errors.New("invalid reality_short_id length")
				}
				if _, err := hex.DecodeString(sid); err != nil {
					return errors.New("invalid reality_short_id hex")
				}
			}
		}
	} else if c.Transport == "vless" {
		if !UUIDValid(c.Token) {
			return errors.New("vless transport requires a valid UUID token")
		}
		if !decode32ByteKey(c.RealityPublicKey) {
			return errors.New("vless transport requires a valid 32-byte reality_public_key")
		}
		if c.ServerName == "" || strings.ContainsAny(c.ServerName, " /\\:@") {
			return errors.New("server_name must be a DNS name")
		}
		if sid := strings.TrimSpace(c.RealityShortID); sid != "" {
			if len(sid) > 16 || len(sid)%2 != 0 {
				return errors.New("invalid reality_short_id length")
			}
			if _, err := hex.DecodeString(sid); err != nil {
				return errors.New("invalid reality_short_id hex")
			}
		}
		if c.VLESSFlow != "" && c.VLESSFlow != "xtls-rprx-vision" && c.VLESSFlow != "xtls-rprx-vision-udp443" {
			return errors.New("unsupported vless_flow")
		}
	} else {
		if !TokenValid(c.Token) {
			return errors.New("invalid server token")
		}
		if c.ServerName == "" || strings.ContainsAny(c.ServerName, " /\\:@") {
			return errors.New("server_name must be a DNS name")
		}
		if c.CertPin != "" {
			pin, err := base64.RawURLEncoding.DecodeString(c.CertPin)
			if err != nil || len(pin) != 32 {
				return errors.New("invalid cert_pin fingerprint")
			}
		}
		if c.Privacy == "" {
			c.Privacy = "normal"
		}
		if c.Privacy != "normal" && c.Privacy != "strict" {
			return errors.New("privacy must be normal or strict")
		}
		if c.Privacy == "strict" && c.ECHConfig == "" {
			return errors.New("strict privacy requires an ECH configuration")
		}
	}
	if c.SOCKSListen == "" {
		c.SOCKSListen = "127.0.0.1:1080"
	}
	if c.HTTPListen == "" {
		c.HTTPListen = "127.0.0.1:8088"
	}
	if c.WebListen == "" {
		c.WebListen = "127.0.0.1:9080"
	}
	seen := map[string]bool{}
	for _, a := range []string{c.SOCKSListen, c.HTTPListen, c.WebListen} {
		h, _, e := net.SplitHostPort(a)
		if e != nil || net.ParseIP(h) == nil || !net.ParseIP(h).IsLoopback() {
			return errors.New("local listeners must use literal loopback addresses")
		}
		if seen[a] {
			return errors.New("local listeners must have different ports")
		}
		seen[a] = true
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 128
	}
	if c.MaxConnections < 1 || c.MaxConnections > 1024 {
		return errors.New("max_connections must be 1..1024")
	}
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = 8
	}
	if c.ConnectTimeout < 1 || c.ConnectTimeout > 60 {
		return errors.New("connect timeout must be 1..60 seconds")
	}
	if c.H2Connections == 0 {
		c.H2Connections = 1
	}
	if c.H2ReadIdle == 0 {
		c.H2ReadIdle = 25
	}
	if c.H2PingTimeout == 0 {
		c.H2PingTimeout = 5
	}
	if c.H2Connections < 1 || c.H2Connections > 16 || c.H2ReadIdle < 1 || c.H2ReadIdle > 120 || c.H2PingTimeout < 1 || c.H2PingTimeout > 30 || (c.H2MaxAge != 0 && (c.H2MaxAge < 10 || c.H2MaxAge > 3600)) {
		return errors.New("invalid H2 pool, health timeout or maximum age")
	}
	return nil
}
func (s *Server) Validate() error {
	if s.Listen == "" {
		s.Listen = ":8443"
	}
	if _, _, e := net.SplitHostPort(s.Listen); e != nil {
		return e
	}
	if s.CertFile == "" || s.KeyFile == "" || !s.ManagedOnly && len(s.Tokens) == 0 || len(s.Tokens) > 32 || s.ManagedOnly && len(s.Tokens) > 0 {
		return errors.New("server requires certificate, key and 1..32 tokens")
	}
	if s.InnerName != "" && (s.InnerCertFile == "" || s.InnerKeyFile == "") {
		return errors.New("inner_name requires inner_cert_file and inner_key_file")
	}
	for _, t := range s.Tokens {
		if !TokenValid(t) {
			return errors.New("invalid server token")
		}
	}
	if s.MaxConnections == 0 {
		s.MaxConnections = 256
	}
	if s.MaxConnections < 1 || s.MaxConnections > 4096 {
		return errors.New("invalid max_connections")
	}
	if s.DialTimeout == 0 {
		s.DialTimeout = 10
	}
	if s.IdleTimeout == 0 {
		s.IdleTimeout = 120
	}
	if s.DialTimeout < 1 || s.DialTimeout > 60 || s.IdleTimeout < 10 || s.IdleTimeout > 3600 {
		return errors.New("invalid server timeout")
	}
	if s.MaxLifetime != 0 && (s.MaxLifetime < 60 || s.MaxLifetime > 86400) {
		return errors.New("max_lifetime_seconds must be 0 or 60..86400")
	}
	if s.BandwidthLimit != 0 && (s.BandwidthLimit < 1024 || s.BandwidthLimit > 1<<30) {
		return errors.New("bandwidth_limit_bytes must be 0 or 1024..1073741824")
	}
	if s.Network != "" && s.Network != "tcp4" && s.Network != "tcp6" {
		return errors.New("network must be empty, tcp4 or tcp6")
	}
	switch s.OutboundIP {
	case "", "prefer_ipv4", "prefer_ipv6", "ipv4", "ipv6":
	default:
		return errors.New("outbound_ip must be empty, prefer_ipv4, prefer_ipv6, ipv4 or ipv6")
	}
	if s.DNSCacheTTL != 0 && (s.DNSCacheTTL < 10 || s.DNSCacheTTL > 3600) {
		return errors.New("dns_cache_ttl_seconds must be 0 or 10..3600")
	}
	if len(s.PreferredTargetIPs) > 128 {
		return errors.New("too many preferred target domains")
	}
	for host, ips := range s.PreferredTargetIPs {
		if host == "" || len(host) > 253 || host != strings.ToLower(strings.TrimSuffix(host, ".")) || strings.ContainsAny(host, " /\\:@*\t\r\n") || net.ParseIP(host) != nil || len(ips) < 1 || len(ips) > 8 {
			return errors.New("preferred_target_ips requires canonical exact domain names and 1..8 public IPs")
		}
		for _, address := range ips {
			ip := net.ParseIP(address)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				return errors.New("preferred_target_ips must contain public IP literals")
			}
		}
	}
	return nil
}
// CertPinError 标识服务端公钥指纹校验或有效期校验失败，供客户端归类为安全阻断错误而非普通网络抖动。
type CertPinError struct {
	Msg string
}

func (e *CertPinError) Error() string { return e.Msg }

func (c Client) TLS() (*tls.Config, error) {
	if c.Transport == "warp" || c.Transport == "vless" {
		return nil, nil
	}
	roots, e := x509.SystemCertPool()
	if e != nil {
		roots = x509.NewCertPool()
	}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, e
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid CA PEM")
		}
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: c.ServerName, RootCAs: roots, ClientSessionCache: tls.NewLRUClientSessionCache(64)}
	if c.CertPin != "" {
		// A pinned self-signed server: trust exactly this public key, nothing from the system store.
		pin := c.CertPin
		check := func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || CertPin(cs.PeerCertificates[0]) != pin {
				return &CertPinError{Msg: "server certificate does not match the pinned fingerprint"}
			}
			now := time.Now()
			if leaf := cs.PeerCertificates[0]; now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return &CertPinError{Msg: "pinned server certificate is not currently valid"}
			}
			return nil
		}
		t.InsecureSkipVerify = true
		t.VerifyConnection = check
		// Go 1.27 在填充 cs.PeerCertificates 之前调用 EncryptedClientHelloRejectionVerify，
		// 且无论回调返回 nil 与否都会发送 ech_required 告警终止握手而绝不发送业务数据；
		// 仅当 PeerCertificates 非空时校验公钥，避免空证书切片掩盖真实的 ECHRejectionError。
		t.EncryptedClientHelloRejectionVerify = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				return check(cs)
			}
			return nil
		}
	}
	if c.Privacy == "strict" {
		b, e := base64.StdEncoding.DecodeString(c.ECHConfig)
		if e != nil {
			return nil, errors.New("invalid ECH base64")
		}
		t.EncryptedClientHelloConfigList = b
	}
	return t, nil
}
type cachedCert struct {
	cert      *tls.Certificate
	certMtime int64
	certSize  int64
	keyMtime  int64
	keySize   int64
}

func (s Server) TLS() (*tls.Config, error) {
	cert, e := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if e != nil {
		return nil, e
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	// Cache parsed certificates in memory and only reload when file mtime/size
	// changes, avoiding disk I/O + PEM/X.509 parsing on every TLS 1.3 handshake.
	var cacheMu sync.RWMutex
	cache := map[string]cachedCert{}
	loadCached := func(certFile, keyFile string) (*tls.Certificate, error) {
		ci, err1 := os.Stat(certFile)
		ki, err2 := os.Stat(keyFile)
		if err1 != nil {
			return nil, err1
		}
		if err2 != nil {
			return nil, err2
		}
		k := certFile + "\x00" + keyFile
		cm, cs := ci.ModTime().UnixNano(), ci.Size()
		km, ks := ki.ModTime().UnixNano(), ki.Size()
		cacheMu.RLock()
		if entry, ok := cache[k]; ok && entry.certMtime == cm && entry.certSize == cs && entry.keyMtime == km && entry.keySize == ks {
			cacheMu.RUnlock()
			return entry.cert, nil
		}
		cacheMu.RUnlock()
		loaded, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		ptr := &loaded
		cacheMu.Lock()
		cache[k] = cachedCert{cert: ptr, certMtime: cm, certSize: cs, keyMtime: km, keySize: ks}
		cacheMu.Unlock()
		return ptr, nil
	}
	t.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		certFile, keyFile := s.CertFile, s.KeyFile
		if s.InnerName != "" && hello.ServerName == s.InnerName {
			certFile, keyFile = s.InnerCertFile, s.InnerKeyFile
		}
		return loadCached(certFile, keyFile)
	}
	if s.ECHKeyFile != "" {
		var key ECHKey
		if e := Read(s.ECHKeyFile, &key); e != nil {
			return nil, e
		}
		// SendAsRetry 置为 false：主动探测者发送 ECH GREASE 时绝不回传真实的 ECHConfig 公钥结构，消除主动探测指纹泄露。
		t.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: key.Config, PrivateKey: key.PrivateKey, SendAsRetry: false}}
	}
	return t, nil
}

type Auth struct{ hashes [][32]byte }

func NewAuth(tokens []string) *Auth {
	a := &Auth{}
	for _, t := range tokens {
		a.hashes = append(a.hashes, sha256.Sum256([]byte("Bearer "+t)))
	}
	return a
}
func (a *Auth) Valid(headers []string) bool {
	v := ""
	if len(headers) == 1 && len(headers[0]) <= 128 {
		v = headers[0]
	}
	h := sha256.Sum256([]byte(v))
	ok := 0
	for _, s := range a.hashes {
		ok |= subtle.ConstantTimeCompare(h[:], s[:])
	}
	return ok == 1
}

// CertPin is the share-link fingerprint: unpadded base64url SHA-256 of the public key.
func CertPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func (c Client) Timeout() time.Duration { return time.Duration(c.ConnectTimeout) * time.Second }
