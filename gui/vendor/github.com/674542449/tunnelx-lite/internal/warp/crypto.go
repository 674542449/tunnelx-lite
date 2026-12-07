// Package warp 实现全新自研二进制加密多路流 TCP 代理协议 TXWarp（txwarp://）。
//
// 核心协议特性（零模仿现有 TLS/HTTP/VLESS/Trojan/SS 协议）：
//  1. 首包零固定魔数：ClientInit 全包与均匀随机字节不可区分（24B 随机盐 + 高位随机化 X25519 临时公钥 +
//     AEAD 认证头 + 64..511B 随机变长填充），支持与主站 HTTPS 及 REALITY 共用同一 TCP 端口无损分流。
//  2. 双重 X25519 1-RTT 前向安全双向认证（Static-Ephemeral + Ephemeral-Ephemeral + Token PSK）：
//     即使静态配置日后泄露，历史抓包流量依然具备 100% 前向保密（PFS）。
//  3. 记录长度动态掩码 + 变长形态填充 + 自动密钥棘轮（Rekey）：
//     每条记录的 4 字节头经独立 AES-256-CTR 密钥流动态异或掩码，消除明文记录长度指纹；
//     小控制帧自动注入随机尾填充；每 1 GiB 或 2^24 条记录自动单向 HKDF 棘轮轮换密钥。
package warp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"sync"
	"time"
)

const (
	protocolVersion byte = 0x01
	cipherAES256GCM byte = 0x01

	clientSaltLen      = 24
	pubKeyLen          = 32
	initPlainHdrLen    = 16
	aeadTagLen         = 16
	clientInitFixedLen = clientSaltLen + pubKeyLen + initPlainHdrLen + aeadTagLen // 88 bytes
	serverInitFixedLen = pubKeyLen + initPlainHdrLen + aeadTagLen                 // 64 bytes

	minClientPadLen = 64
	maxClientPadLen = 511
	minServerPadLen = 32
	maxServerPadLen = 255

	recordHdrLen      = 4
	maxPlainFrameSize = 65280 // plainFrameLen(<=65280) + padLen(<=255) <= 65535

	recFlagRekey byte = 1 << 0

	rekeyMaxRecords = 1 << 24
	rekeyMaxBytes   = 1 << 30 // 1 GiB

	maxClockSkewSeconds = 120
	maxReplayEntries    = 65536

	realityPrefaceMagic   byte = 0x57
	realityPrefaceVersion byte = 0x01
	realityAckOK          byte = 0x00
)

var (
	errNotWarp       = errors.New("not a valid TXWarp handshake")
	errBadServerInit = errors.New("TXWarp server authentication failed")
	errRecordCorrupt = errors.New("TXWarp encrypted record corrupted")
)

// GenerateKeyPair 生成一对全新的服务端静态 X25519 密钥对（43 字符无填充 base64url）。
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// PublicKeyFromPrivate 从服务端私钥推导对应的公钥字符串（base64url）。
func PublicKeyFromPrivate(privB64 string) (string, error) {
	_, pub, _, err := parsePrivateKey(privB64)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(pub.Bytes()), nil
}

// ValidatePublicKey 校验客户端分享链接中的服务端公钥格式是否合法。
func ValidatePublicKey(pubB64 string) error {
	_, _, err := parsePublicKey(pubB64)
	return err
}

func parsePublicKey(pubB64 string) (*ecdh.PublicKey, [32]byte, error) {
	var raw [32]byte
	b, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil || len(b) != 32 {
		return nil, raw, errors.New("invalid TXWarp X25519 public key")
	}
	copy(raw[:], b)
	raw[31] &= 0x7f
	k, err := ecdh.X25519().NewPublicKey(raw[:])
	if err != nil {
		return nil, raw, err
	}
	return k, raw, nil
}

func parsePrivateKey(privB64 string) (*ecdh.PrivateKey, *ecdh.PublicKey, [32]byte, error) {
	var pubRaw [32]byte
	b, err := base64.RawURLEncoding.DecodeString(privB64)
	if err != nil || len(b) != 32 {
		return nil, nil, pubRaw, errors.New("invalid TXWarp X25519 private key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, nil, pubRaw, err
	}
	pub := priv.PublicKey()
	copy(pubRaw[:], pub.Bytes())
	return priv, pub, pubRaw, nil
}

// encodeWirePubKey 将 X25519 公钥的最高位（bit 255）随机化，使线上的 32 字节完全服从 [0..255] 均匀分布。
func encodeWirePubKey(pub *ecdh.PublicKey) ([32]byte, error) {
	var out [32]byte
	copy(out[:], pub.Bytes())
	var hi [1]byte
	if _, err := io.ReadFull(rand.Reader, hi[:]); err != nil {
		return out, err
	}
	out[31] = (out[31] & 0x7f) | (hi[0] & 0x80)
	return out, nil
}

func decodeWirePubKey(wire [32]byte) (*ecdh.PublicKey, error) {
	clean := wire
	clean[31] &= 0x7f
	return ecdh.X25519().NewPublicKey(clean[:])
}

func hashToken(token string) [32]byte {
	return sha256.Sum256([]byte("txwarp-v1-token:" + token))
}

// avoidCleartextPrefix 确保随机首包前 4 字节绝不碰巧命中 TLS Handshake 头或常见明文 HTTP 方法前缀，
// 使同端口分流器能在 0ms 内将明文 HTTP / TLS 探针直接分流给主站。
func avoidCleartextPrefix(salt *[clientSaltLen]byte) {
	for {
		isTLS := salt[0] == 0x16 && salt[1] == 0x03 && salt[2] <= 0x04
		p4 := string(salt[:4])
		isHTTP := p4 == "GET " || p4 == "POST" || p4 == "HEAD" || p4 == "PUT " ||
			p4 == "DELE" || p4 == "OPTI" || p4 == "CONN" || p4 == "PRI "
		if !isTLS && !isHTTP {
			return
		}
		_, _ = io.ReadFull(rand.Reader, salt[:4])
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func newMaskStream(key []byte) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	iv := sha256.Sum256(append([]byte("txwarp-v1-mask-iv:"), key[:32]...))
	return cipher.NewCTR(blk, iv[:aes.BlockSize]), nil
}

// replayGuard 在 ±120s 时间窗内拦截重放的 ClientInit（上限 65536 条，满额拒绝而不清空有效表）。
type replayGuard struct {
	mu       sync.Mutex
	seen     map[[32]byte]int64
	lastWash int64
}

func newReplayGuard() *replayGuard {
	return &replayGuard{seen: make(map[[32]byte]int64, 256)}
}

func (g *replayGuard) CheckAndAdd(id [32]byte, nowUnix int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if nowUnix-g.lastWash >= 30 || len(g.seen) >= maxReplayEntries {
		cutoff := nowUnix - (maxClockSkewSeconds*2 + 15)
		for k, ts := range g.seen {
			if ts < cutoff {
				delete(g.seen, k)
			}
		}
		g.lastWash = nowUnix
	}
	if _, dup := g.seen[id]; dup {
		return false
	}
	if len(g.seen) >= maxReplayEntries {
		return false
	}
	g.seen[id] = nowUnix
	return true
}

// recordCipher 管理单向（读或写）的长度掩码流与 AES-256-GCM AEAD 密钥棘轮。
type recordCipher struct {
	key   [32]byte
	aead  cipher.AEAD
	mask  cipher.Stream
	epoch uint32
	seq   uint64
	bytes uint64
}

func newRecordCipher(trafficKey, maskKey []byte) (*recordCipher, error) {
	rc := &recordCipher{}
	copy(rc.key[:], trafficKey[:32])
	aead, err := newAESGCM(rc.key[:])
	if err != nil {
		return nil, err
	}
	ms, err := newMaskStream(maskKey[:32])
	if err != nil {
		return nil, err
	}
	rc.aead = aead
	rc.mask = ms
	return rc, nil
}

func (rc *recordCipher) makeNonce() [12]byte {
	var n [12]byte
	binary.BigEndian.PutUint32(n[0:4], rc.epoch)
	binary.BigEndian.PutUint64(n[4:12], rc.seq)
	return n
}

func (rc *recordCipher) ratchet() error {
	var salt [4]byte
	binary.BigEndian.PutUint32(salt[:], rc.epoch)
	nextKey, err := hkdf.Key(sha256.New, rc.key[:], salt[:], "txwarp-v1-ratchet", 32)
	if err != nil {
		return err
	}
	copy(rc.key[:], nextKey)
	aead, err := newAESGCM(rc.key[:])
	if err != nil {
		return err
	}
	rc.aead = aead
	rc.epoch++
	rc.seq = 0
	rc.bytes = 0
	return nil
}

// sealRecord 将 plainFrames 封装为带掩码长度头与可选随机填充的完整加密记录写入 dst。
func (rc *recordCipher) sealRecord(dst []byte, plainFrames []byte, forcePad bool) ([]byte, error) {
	if len(plainFrames) > maxPlainFrameSize {
		return nil, errors.New("TXWarp plain frame exceeds max record size")
	}
	padLen := 0
	if forcePad || (rc.epoch == 0 && rc.seq < 6 && len(plainFrames) < 512) {
		padLen = 32 + mathrand.IntN(96)
		if len(plainFrames)+padLen > 65535 {
			padLen = 65535 - len(plainFrames)
		}
	}
	var flags byte
	needRatchet := rc.seq+1 >= rekeyMaxRecords || rc.bytes+uint64(len(plainFrames)) >= rekeyMaxBytes
	if needRatchet {
		flags |= recFlagRekey
	}

	var plainHdr [recordHdrLen]byte
	plainHdr[0] = flags
	plainHdr[1] = byte(padLen)
	binary.BigEndian.PutUint16(plainHdr[2:4], uint16(len(plainFrames)))

	var maskedHdr [recordHdrLen]byte
	rc.mask.XORKeyStream(maskedHdr[:], plainHdr[:])

	plainTotal := len(plainFrames) + padLen
	totalWire := recordHdrLen + plainTotal + aeadTagLen
	start := len(dst)
	if cap(dst)-start < totalWire {
		grown := make([]byte, start, start+totalWire)
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:start+totalWire]
	copy(dst[start:start+recordHdrLen], maskedHdr[:])

	plainSlice := dst[start+recordHdrLen : start+recordHdrLen+plainTotal]
	copy(plainSlice[:len(plainFrames)], plainFrames)
	if padLen > 0 {
		fillFastPad(plainSlice[len(plainFrames):])
	}

	nonce := rc.makeNonce()
	rc.aead.Seal(plainSlice[:0], nonce[:], plainSlice, plainHdr[:])
	rc.seq++
	rc.bytes += uint64(len(plainFrames))

	if needRatchet {
		if err := rc.ratchet(); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

// readRecord 从 r 读取并解密下一条 TXWarp 记录，返回去除填充后的有效载荷切片（复用 scratch 缓冲）。
func (rc *recordCipher) readRecord(r io.Reader, cipherScratch, plainScratch *[]byte) ([]byte, error) {
	var maskedHdr [recordHdrLen]byte
	if _, err := io.ReadFull(r, maskedHdr[:]); err != nil {
		return nil, err
	}
	var plainHdr [recordHdrLen]byte
	rc.mask.XORKeyStream(plainHdr[:], maskedHdr[:])

	flags := plainHdr[0]
	if flags&^recFlagRekey != 0 {
		return nil, errRecordCorrupt
	}
	padLen := int(plainHdr[1])
	frameLen := int(binary.BigEndian.Uint16(plainHdr[2:4]))
	plainTotal := frameLen + padLen
	if plainTotal > 65535 {
		return nil, errRecordCorrupt
	}
	cipherTotal := plainTotal + aeadTagLen
	if cap(*cipherScratch) < cipherTotal {
		*cipherScratch = make([]byte, cipherTotal)
	}
	cbuf := (*cipherScratch)[:cipherTotal]
	if _, err := io.ReadFull(r, cbuf); err != nil {
		return nil, err
	}

	if cap(*plainScratch) < plainTotal {
		*plainScratch = make([]byte, plainTotal)
	}
	nonce := rc.makeNonce()
	out, err := rc.aead.Open((*plainScratch)[:0], nonce[:], cbuf, plainHdr[:])
	if err != nil {
		return nil, errRecordCorrupt
	}
	rc.seq++
	rc.bytes += uint64(frameLen)

	if flags&recFlagRekey != 0 {
		if err := rc.ratchet(); err != nil {
			return nil, err
		}
	}
	return out[:frameLen], nil
}

func fillFastPad(b []byte) {
	for i := 0; i < len(b); {
		v := mathrand.Uint64()
		for j := 0; j < 8 && i < len(b); j++ {
			b[i] = byte(v)
			v >>= 8
			i++
		}
	}
}

type sessionCiphers struct {
	read  *recordCipher
	write *recordCipher
}

func deriveSessionKeys(ssStatic, ssEph []byte, tokHash [32]byte, transcript [32]byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ssStatic)+len(ssEph)+32)
	ikm = append(ikm, ssStatic...)
	ikm = append(ikm, ssEph...)
	ikm = append(ikm, tokHash[:]...)
	// 160 bytes: sinitKey(32) || c2sKey(32) || c2sMask(32) || s2cKey(32) || s2cMask(32)
	return hkdf.Key(sha256.New, ikm, transcript[:], "txwarp-v1-session", 160)
}

// clientHandshake 执行客户端 1-RTT 双向认证前向安全握手。
func clientHandshake(rw io.ReadWriter, srvStaticPub *ecdh.PublicKey, tokHash [32]byte) (*sessionCiphers, error) {
	var salt [clientSaltLen]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, err
	}
	avoidCleartextPrefix(&salt)

	cliEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cliEphWire, err := encodeWirePubKey(cliEphPriv.PublicKey())
	if err != nil {
		return nil, err
	}
	ssStatic, err := cliEphPriv.ECDH(srvStaticPub)
	if err != nil {
		return nil, err
	}

	ikm := make([]byte, 0, len(ssStatic)+32)
	ikm = append(ikm, ssStatic...)
	ikm = append(ikm, tokHash[:]...)
	hsKey, err := hkdf.Key(sha256.New, ikm, salt[:], "txwarp-v1-cinit", 32)
	if err != nil {
		return nil, err
	}
	hsAEAD, err := newAESGCM(hsKey)
	if err != nil {
		return nil, err
	}

	padLen := minClientPadLen + mathrand.IntN(maxClientPadLen-minClientPadLen+1)
	var plainHdr [initPlainHdrLen]byte
	plainHdr[0] = protocolVersion
	plainHdr[1] = cipherAES256GCM
	binary.BigEndian.PutUint16(plainHdr[2:4], uint16(padLen))
	binary.BigEndian.PutUint64(plainHdr[4:12], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint32(plainHdr[12:16], mathrand.Uint32())

	wirePkt := make([]byte, clientInitFixedLen+padLen)
	copy(wirePkt[0:clientSaltLen], salt[:])
	copy(wirePkt[clientSaltLen:clientSaltLen+pubKeyLen], cliEphWire[:])
	aad := wirePkt[:clientSaltLen+pubKeyLen]

	var zeroNonce [12]byte
	hsAEAD.Seal(wirePkt[clientSaltLen+pubKeyLen:clientSaltLen+pubKeyLen], zeroNonce[:], plainHdr[:], aad)
	if _, err := io.ReadFull(rand.Reader, wirePkt[clientInitFixedLen:]); err != nil {
		return nil, err
	}
	transcript := sha256.Sum256(wirePkt)

	if _, err := rw.Write(wirePkt); err != nil {
		return nil, err
	}

	// 读取并校验 ServerInit
	var srvFixed [serverInitFixedLen]byte
	if _, err := io.ReadFull(rw, srvFixed[:]); err != nil {
		return nil, err
	}
	var srvEphWire [32]byte
	copy(srvEphWire[:], srvFixed[:32])
	srvEphPub, err := decodeWirePubKey(srvEphWire)
	if err != nil {
		return nil, errBadServerInit
	}
	ssEph, err := cliEphPriv.ECDH(srvEphPub)
	if err != nil {
		return nil, errBadServerInit
	}

	keys, err := deriveSessionKeys(ssStatic, ssEph, tokHash, transcript)
	if err != nil {
		return nil, err
	}
	sinitAEAD, err := newAESGCM(keys[0:32])
	if err != nil {
		return nil, err
	}
	srvAAD := make([]byte, 64)
	copy(srvAAD[0:32], transcript[:])
	copy(srvAAD[32:64], srvEphWire[:])
	var srvPlain [initPlainHdrLen]byte
	if _, err := sinitAEAD.Open(srvPlain[:0], zeroNonce[:], srvFixed[32:serverInitFixedLen], srvAAD); err != nil {
		return nil, errBadServerInit
	}
	if srvPlain[0] != protocolVersion || srvPlain[1] != cipherAES256GCM {
		return nil, errBadServerInit
	}
	srvPadLen := int(binary.BigEndian.Uint16(srvPlain[2:4]))
	if srvPadLen > maxServerPadLen {
		return nil, errBadServerInit
	}
	if srvPadLen > 0 {
		if _, err := io.CopyN(io.Discard, rw, int64(srvPadLen)); err != nil {
			return nil, err
		}
	}

	writeCip, err := newRecordCipher(keys[32:64], keys[64:96])
	if err != nil {
		return nil, err
	}
	readCip, err := newRecordCipher(keys[96:128], keys[128:160])
	if err != nil {
		return nil, err
	}
	return &sessionCiphers{read: readCip, write: writeCip}, nil
}

// serverTryHandshake 零破坏地预读前 88 字节验证是否为合法 TXWarp 握手：
//   - 若验证失败（包括明文 HTTP、随机乱码探测、错误密钥或重放包），绝不消费 pc 中的已预读字节，返回 (nil, false, nil)；
//   - 若验证成功，消费完整 ClientInit 并回写 ServerInit，返回已建立的前向安全会话密钥。
func serverTryHandshake(pc PeekConn, srvStaticPriv *ecdh.PrivateKey, tokHashes [][32]byte, replay *replayGuard) (*sessionCiphers, bool, error) {
	peeked, err := pc.Peek(clientInitFixedLen)
	if err != nil || len(peeked) < clientInitFixedLen {
		return nil, false, nil
	}

	var cliEphWire [32]byte
	copy(cliEphWire[:], peeked[clientSaltLen:clientSaltLen+pubKeyLen])
	cliEphPub, err := decodeWirePubKey(cliEphWire)
	if err != nil {
		return nil, false, nil
	}
	ssStatic, err := srvStaticPriv.ECDH(cliEphPub)
	if err != nil {
		return nil, false, nil
	}

	salt := peeked[:clientSaltLen]
	aad := peeked[:clientSaltLen+pubKeyLen]
	sealedHdr := peeked[clientSaltLen+pubKeyLen : clientInitFixedLen]
	var zeroNonce [12]byte
	var plainHdr [initPlainHdrLen]byte
	var matchedTok [32]byte
	authed := false

	for _, th := range tokHashes {
		ikm := make([]byte, 0, len(ssStatic)+32)
		ikm = append(ikm, ssStatic...)
		ikm = append(ikm, th[:]...)
		hsKey, kerr := hkdf.Key(sha256.New, ikm, salt, "txwarp-v1-cinit", 32)
		if kerr != nil {
			continue
		}
		hsAEAD, aerr := newAESGCM(hsKey)
		if aerr != nil {
			continue
		}
		if _, oerr := hsAEAD.Open(plainHdr[:0], zeroNonce[:], sealedHdr, aad); oerr == nil {
			matchedTok = th
			authed = true
			break
		}
	}
	if !authed {
		return nil, false, nil
	}

	if plainHdr[0] != protocolVersion || plainHdr[1] != cipherAES256GCM {
		return nil, false, nil
	}
	padLen := int(binary.BigEndian.Uint16(plainHdr[2:4]))
	if padLen < minClientPadLen || padLen > maxClientPadLen {
		return nil, false, nil
	}
	ts := int64(binary.BigEndian.Uint64(plainHdr[4:12]))
	now := time.Now().Unix()
	diff := now - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > maxClockSkewSeconds {
		return nil, false, nil
	}
	replayID := sha256.Sum256(aad)
	if replay != nil && !replay.CheckAndAdd(replayID, now) {
		return nil, false, nil
	}

	// 已通过全部密码学与防重放验证，正式从连接消费 ClientInit（88 + padLen 字节）
	fullClientInit := make([]byte, clientInitFixedLen+padLen)
	if _, err := io.ReadFull(pc, fullClientInit); err != nil {
		return nil, true, err
	}
	transcript := sha256.Sum256(fullClientInit)

	srvEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, true, err
	}
	srvEphWire, err := encodeWirePubKey(srvEphPriv.PublicKey())
	if err != nil {
		return nil, true, err
	}
	ssEph, err := srvEphPriv.ECDH(cliEphPub)
	if err != nil {
		return nil, true, err
	}

	keys, err := deriveSessionKeys(ssStatic, ssEph, matchedTok, transcript)
	if err != nil {
		return nil, true, err
	}
	sinitAEAD, err := newAESGCM(keys[0:32])
	if err != nil {
		return nil, true, err
	}

	srvPadLen := minServerPadLen + mathrand.IntN(maxServerPadLen-minServerPadLen+1)
	var srvPlain [initPlainHdrLen]byte
	srvPlain[0] = protocolVersion
	srvPlain[1] = cipherAES256GCM
	binary.BigEndian.PutUint16(srvPlain[2:4], uint16(srvPadLen))
	binary.BigEndian.PutUint64(srvPlain[4:12], uint64(time.Now().UnixMilli()))

	srvAAD := make([]byte, 64)
	copy(srvAAD[0:32], transcript[:])
	copy(srvAAD[32:64], srvEphWire[:])

	srvWire := make([]byte, serverInitFixedLen+srvPadLen)
	copy(srvWire[0:32], srvEphWire[:])
	sinitAEAD.Seal(srvWire[32:32], zeroNonce[:], srvPlain[:], srvAAD)
	if _, err := io.ReadFull(rand.Reader, srvWire[serverInitFixedLen:]); err != nil {
		return nil, true, err
	}
	if _, err := pc.Write(srvWire); err != nil {
		return nil, true, err
	}

	readCip, err := newRecordCipher(keys[32:64], keys[64:96])
	if err != nil {
		return nil, true, err
	}
	writeCip, err := newRecordCipher(keys[96:128], keys[128:160])
	if err != nil {
		return nil, true, err
	}
	return &sessionCiphers{read: readCip, write: writeCip}, true, nil
}

// clientRealityPreface 在已完成外层 REALITY TLS 1.3 握手的连接上发送 [0x57, 0x01, tokHash(32B)]
// 声明切入 TXWarp over REALITY 会话，并校验服务端返回的 2 字节确认 [0x57, 0x00]。
func clientRealityPreface(rw io.ReadWriter, tokHash [32]byte) error {
	var pkt [34]byte
	pkt[0] = realityPrefaceMagic
	pkt[1] = realityPrefaceVersion
	copy(pkt[2:34], tokHash[:])
	if _, err := rw.Write(pkt[:]); err != nil {
		return err
	}
	var ack [2]byte
	if _, err := io.ReadFull(rw, ack[:]); err != nil {
		return err
	}
	if ack[0] != realityPrefaceMagic || ack[1] != realityAckOK {
		return errors.New("TXWarp REALITY token authentication failed")
	}
	return nil
}

// serverVerifyRealityPreface 校验已由 REALITY 分流器消费首字节 0x57 后的 33 字节客户端鉴权头，
// 通过后回写 2 字节应答 [0x57, 0x00]。
func serverVerifyRealityPreface(r io.Reader, w io.Writer, tokHashes [][32]byte) error {
	var buf [33]byte // version(1B) + tokHash(32B)
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return err
	}
	if buf[0] != realityPrefaceVersion {
		return errNotWarp
	}
	matched := false
	for _, th := range tokHashes {
		if subtle.ConstantTimeCompare(buf[1:33], th[:]) == 1 {
			matched = true
		}
	}
	if !matched {
		return errNotWarp
	}
	_, err := w.Write([]byte{realityPrefaceMagic, realityAckOK})
	return err
}
