package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Version = "1"

// Client 描述客户端连接单一或链式节点所需的全部核心配置。
type Client struct {
	Protocol           string `json:"protocol,omitempty"` // "txwarp"、"vless"、"hysteria2"、"tuic"、"anytls"、"socks5" 或 "http"
	ServerName         string `json:"server_name"`
	ServerIP           string `json:"server_ip"`
	TargetHost         string `json:"target_host,omitempty"` // 链式落地节点原始域名或地址（允许前置代理远端解析）
	Port               int    `json:"port"`
	Username           string `json:"username,omitempty"`
	Token              string `json:"token"`
	Transport          string `json:"transport"`
	TLS                bool   `json:"tls,omitempty"`
	Chained            bool   `json:"chained,omitempty"` // 是否作为链式代理的下游跳
	CertPin            string `json:"cert_pin,omitempty"` // 64 位小写 hex 叶子证书 SHA-256 指纹
	Insecure           bool   `json:"insecure,omitempty"`
	WarpPublicKey      string `json:"warp_public_key,omitempty"`
	RealityPublicKey   string `json:"reality_public_key,omitempty"`
	RealityShortID     string `json:"reality_short_id,omitempty"`
	RealityFingerprint string `json:"reality_fingerprint,omitempty"`
	VLESSFlow          string `json:"vless_flow,omitempty"`
	Obfs               string `json:"obfs,omitempty"`
	ObfsPassword       string `json:"obfs_password,omitempty"`
	UpMbps             int    `json:"up_mbps,omitempty"`
	DownMbps           int    `json:"down_mbps,omitempty"`
	UUID               string `json:"uuid,omitempty"`
	ALPN               string `json:"alpn,omitempty"`
	UDPRelayMode       string `json:"udp_relay_mode,omitempty"`
	SOCKSListen        string `json:"socks_listen"`
	HTTPListen         string `json:"http_listen"`
	WebListen          string `json:"web_listen"`
	MaxConnections     int    `json:"max_connections"`
	ConnectTimeout     int    `json:"connect_timeout_seconds"`
	DeviceID           string `json:"device_id,omitempty"`
}

// Server 描述五协议独立端口并行运行的服务端配置。
type Server struct {
	WarpListen        string `json:"warp_listen,omitempty"`
	WarpPrivateKey    string `json:"warp_private_key,omitempty"`
	Tokens            []string `json:"tokens,omitempty"`
	VLESSListen       string `json:"vless_listen,omitempty"`
	RealityUUID       string `json:"reality_uuid,omitempty"`
	RealityPrivateKey string `json:"reality_private_key,omitempty"`
	RealityShortID    string `json:"reality_short_id,omitempty"`
	RealityDest       string `json:"reality_dest,omitempty"`
	RealityNames      []string `json:"reality_names,omitempty"`
	Hy2Listen         string `json:"hy2_listen,omitempty"`
	Hy2Password       string `json:"hy2_password,omitempty"`
	Hy2Obfs           string `json:"hy2_obfs,omitempty"`
	Hy2ObfsPassword   string `json:"hy2_obfs_password,omitempty"`
	TUICListen        string `json:"tuic_listen,omitempty"`
	TUICUUID          string `json:"tuic_uuid,omitempty"`
	TUICPassword      string `json:"tuic_password,omitempty"`
	AnyTLSListen      string `json:"anytls_listen,omitempty"`
	AnyTLSPassword    string `json:"anytls_password,omitempty"`
	CertFile          string `json:"cert_file,omitempty"`
	KeyFile           string `json:"key_file,omitempty"`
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
	Network               string              `json:"network,omitempty"` // "", "tcp4" 或 "tcp6"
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

// NormalizeProtocol 将客户端协议/传输名称规范化为标准值之一。
func NormalizeProtocol(proto, transport string) string {
	for _, v := range []string{proto, transport} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "txwarp", "warp":
			return "txwarp"
		case "vless":
			return "vless"
		case "hysteria2", "hy2":
			return "hysteria2"
		case "tuic":
			return "tuic"
		case "anytls":
			return "anytls"
		case "socks5", "socks", "socks5h":
			return "socks5"
		case "http", "https":
			return "http"
		}
	}
	return ""
}

func (c *Client) Validate() error {
	if c.DeviceID != "" {
		b, e := hex.DecodeString(c.DeviceID)
		if e != nil || len(b) != 16 {
			return errors.New("device_id must be 16-byte hex")
		}
	}
	norm := NormalizeProtocol(c.Protocol, c.Transport)
	if norm == "" {
		return errors.New("protocol/transport must be txwarp, vless, hysteria2, tuic, anytls, socks5 or http")
	}
	c.Protocol = norm
	if norm == "txwarp" {
		c.Transport = "warp"
	} else {
		c.Transport = norm
	}

	c.TargetHost = strings.Trim(strings.TrimSpace(c.TargetHost), "[]")
	if !c.Chained {
		if net.ParseIP(c.ServerIP) == nil {
			return errors.New("server_ip must be a literal bootstrap IP; no local DNS lookup")
		}
	} else if net.ParseIP(c.ServerIP) == nil {
		if c.TargetHost == "" || len(c.TargetHost) > 253 || strings.ContainsAny(c.TargetHost, " \t\r\n/\\@?#") {
			return errors.New("chained hop requires server_ip or valid target_host")
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("invalid server port")
	}

	switch norm {
	case "txwarp":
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

	case "vless":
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

	case "hysteria2":
		if strings.TrimSpace(c.Token) == "" {
			return errors.New("hysteria2 requires a password")
		}
		if c.Obfs != "" && c.Obfs != "salamander" {
			return errors.New("unsupported hysteria2 obfs type")
		}
		if c.Obfs == "salamander" && strings.TrimSpace(c.ObfsPassword) == "" {
			return errors.New("hysteria2 salamander obfs requires obfs_password")
		}
		if strings.TrimSpace(c.CertPin) != "" {
			normPin, err := NormalizePinSHA256(c.CertPin)
			if err != nil {
				return err
			}
			c.CertPin = normPin
		}

	case "tuic":
		if !UUIDValid(c.UUID) {
			return errors.New("tuic requires a valid UUID")
		}
		if strings.TrimSpace(c.Token) == "" {
			return errors.New("tuic requires a password")
		}
		if c.UDPRelayMode == "" {
			c.UDPRelayMode = "native"
		}
		if c.UDPRelayMode != "native" && c.UDPRelayMode != "quic" {
			return errors.New("tuic udp_relay_mode must be native or quic")
		}
		if strings.TrimSpace(c.CertPin) != "" {
			normPin, err := NormalizePinSHA256(c.CertPin)
			if err != nil {
				return err
			}
			c.CertPin = normPin
		}

	case "anytls":
		if strings.TrimSpace(c.Token) == "" {
			return errors.New("anytls requires a password")
		}
		if strings.TrimSpace(c.CertPin) != "" {
			normPin, err := NormalizePinSHA256(c.CertPin)
			if err != nil {
				return err
			}
			c.CertPin = normPin
		}

	case "socks5":
		if len(c.Username) > 255 || len(c.Token) > 255 {
			return errors.New("socks5 username/password must be at most 255 bytes")
		}

	case "http":
		if c.TLS && strings.TrimSpace(c.CertPin) != "" {
			normPin, err := NormalizePinSHA256(c.CertPin)
			if err != nil {
				return err
			}
			c.CertPin = normPin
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
		h, p, e := net.SplitHostPort(a)
		if e != nil || net.ParseIP(h) == nil || !net.ParseIP(h).IsLoopback() {
			return errors.New("local listeners must use literal loopback addresses")
		}
		if p != "0" && seen[a] {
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
		c.ConnectTimeout = 12
	}
	if c.ConnectTimeout < 1 || c.ConnectTimeout > 60 {
		return errors.New("connect timeout must be 1..60 seconds")
	}
	return nil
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

func validShortID(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *Server) Validate() error {
	configured := 0
	usedPorts := map[int]string{}
	registerPort := func(name, listen string) error {
		if listen == "" {
			return nil
		}
		_, portStr, err := net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("%s listen address invalid: %w", name, err)
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 0 || p > 65535 || (portStr != "0" && strings.TrimLeft(portStr, "0") != portStr) {
			return fmt.Errorf("%s listen port invalid: %q", name, portStr)
		}
		configured++
		if p != 0 {
			if prev, exists := usedPorts[p]; exists {
				return fmt.Errorf("port %d conflict between %s and %s", p, prev, name)
			}
			usedPorts[p] = name
		}
		return nil
	}

	if err := registerPort("txwarp", s.WarpListen); err != nil {
		return err
	}
	if s.WarpListen != "" {
		if !valid32ByteKey(s.WarpPrivateKey) {
			return errors.New("txwarp requires valid warp_private_key")
		}
		if len(s.Tokens) == 0 || len(s.Tokens) > 32 {
			return errors.New("txwarp requires 1..32 tokens")
		}
		for _, t := range s.Tokens {
			if !TokenValid(t) {
				return errors.New("invalid server token")
			}
		}
	}

	if err := registerPort("vless", s.VLESSListen); err != nil {
		return err
	}
	if s.VLESSListen != "" {
		if !UUIDValid(s.RealityUUID) || s.RealityDest == "" {
			return errors.New("vless requires reality_uuid and reality_dest")
		}
		if !valid32ByteKey(s.RealityPrivateKey) {
			return errors.New("vless requires valid reality_private_key")
		}
		if !validShortID(s.RealityShortID) {
			return errors.New("vless invalid reality_short_id")
		}
	}

	if err := registerPort("hysteria2", s.Hy2Listen); err != nil {
		return err
	}
	if s.Hy2Listen != "" {
		if strings.TrimSpace(s.Hy2Password) == "" {
			return errors.New("hysteria2 requires hy2_password")
		}
		if s.Hy2Obfs != "" && s.Hy2Obfs != "salamander" {
			return errors.New("unsupported hy2_obfs type")
		}
		if s.Hy2Obfs == "salamander" && strings.TrimSpace(s.Hy2ObfsPassword) == "" {
			return errors.New("hysteria2 salamander obfs requires hy2_obfs_password")
		}
	}

	if err := registerPort("tuic", s.TUICListen); err != nil {
		return err
	}
	if s.TUICListen != "" {
		if !UUIDValid(s.TUICUUID) || strings.TrimSpace(s.TUICPassword) == "" {
			return errors.New("tuic requires tuic_uuid and tuic_password")
		}
	}

	if err := registerPort("anytls", s.AnyTLSListen); err != nil {
		return err
	}
	if s.AnyTLSListen != "" {
		if strings.TrimSpace(s.AnyTLSPassword) == "" {
			return errors.New("anytls requires anytls_password")
		}
	}

	if configured == 0 {
		return errors.New("server requires at least one protocol listener")
	}
	if (s.Hy2Listen != "" || s.TUICListen != "" || s.AnyTLSListen != "") && (s.CertFile == "" || s.KeyFile == "") {
		return errors.New("hysteria2/tuic/anytls require cert_file and key_file")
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

// CertPinError 标识服务端证书指纹校验或有效期校验失败，供客户端归类为安全阻断错误而非普通网络抖动。
type CertPinError struct {
	Msg string
}

func (e *CertPinError) Error() string { return e.Msg }

type cachedCert struct {
	cert      *tls.Certificate
	certMtime int64
	certSize  int64
	keyMtime  int64
	keySize   int64
}

func (s Server) TLS() (*tls.Config, error) {
	if s.CertFile == "" || s.KeyFile == "" {
		return nil, nil
	}
	cert, e := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if e != nil {
		return nil, e
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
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
	t.GetCertificate = func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return loadCached(s.CertFile, s.KeyFile)
	}
	return t, nil
}

// LoadTLSCertificates 加载证书并在可能时解析 Leaf 供 QUIC / AnyTLS 服务端复用。
func (s Server) LoadTLSCertificates() ([]tls.Certificate, error) {
	if s.CertFile == "" || s.KeyFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if err != nil {
		return nil, err
	}
	return []tls.Certificate{cert}, nil
}

func AuthHashMatch(hashes [][32]byte, candidate string) bool {
	if len(candidate) > 128 {
		return false
	}
	h := sha256.Sum256([]byte(candidate))
	ok := 0
	for _, s := range hashes {
		ok |= subtle.ConstantTimeCompare(h[:], s[:])
	}
	return ok == 1
}

func (c Client) Timeout() time.Duration { return time.Duration(c.ConnectTimeout) * time.Second }
