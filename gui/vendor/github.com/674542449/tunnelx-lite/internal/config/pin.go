package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// CertPinSHA256 返回叶子证书 DER 原文的 64 位小写十六进制 SHA-256 指纹（兼容 Hysteria 2 pinSHA256 格式）。
func CertPinSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// NormalizePinSHA256 标准化并校验 64 位十六进制 SHA-256 证书指纹（自动去除 sha256: 前缀、冒号、连字符与所有空白并转为小写）。
func NormalizePinSHA256(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "sha256:")
	clean = strings.TrimPrefix(clean, "sha-256:")
	clean = strings.Join(strings.Fields(clean), "")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	if len(clean) != 64 {
		return "", errors.New("证书指纹（pinSHA256）长度无效，应为 64 位十六进制字符")
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", errors.New("证书指纹（pinSHA256）格式无效")
	}
	return clean, nil
}

// VerifyTLSCertPin 构造严格校验对端叶子证书 SHA-256 指纹及有效期的 VerifyPeerCertificate 回调。
func VerifyTLSCertPin(normalizedHex string) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	want, _ := hex.DecodeString(normalizedHex)
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 || len(want) != 32 {
			return &CertPinError{Msg: "tls: missing server certificate for pin verification"}
		}
		sum := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(sum[:], want) != 1 {
			return &CertPinError{Msg: "tls: server certificate SHA-256 fingerprint mismatch"}
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return &CertPinError{Msg: "tls: invalid server certificate: " + err.Error()}
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return &CertPinError{Msg: "tls: server certificate expired or not yet valid"}
		}
		return nil
	}
}
