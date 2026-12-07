package tuic

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
)

func sendDatagramChunks(qc *quic.Conn, assocID, pktID uint16, target string, payload []byte) error {
	chunkSize := 1000
	for retry := 0; retry < 3; retry++ {
		if len(payload) <= chunkSize {
			hdr, err := encodeUDPPacketHeader(assocID, pktID, 1, 0, uint16(len(payload)), target)
			if err != nil {
				return err
			}
			err = qc.SendDatagram(append(hdr, payload...))
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > int64(len(hdr)+16) {
				next := int(tooLarge.MaxDatagramPayloadSize) - len(hdr) - 8
				if next < 64 {
					next = 64
				}
				if next < chunkSize {
					chunkSize = next
					continue
				}
			}
			return err
		}
		chunks := (len(payload) + chunkSize - 1) / chunkSize
		if chunks > 255 {
			return errors.New("tuic: udp datagram too large")
		}
		var tooLarge *quic.DatagramTooLargeError
		needShrink := false
		for i := 0; i < chunks; i++ {
			start := i * chunkSize
			end := min(len(payload), start+chunkSize)
			part := payload[start:end]
			hdr, err := encodeUDPPacketHeader(assocID, pktID, uint8(chunks), uint8(i), uint16(len(part)), target)
			if err != nil {
				return err
			}
			if err := qc.SendDatagram(append(hdr, part...)); err != nil {
				if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > int64(len(hdr)+16) {
					next := int(tooLarge.MaxDatagramPayloadSize) - len(hdr) - 8
					if next < 64 {
						next = 64
					}
					if next < chunkSize {
						chunkSize = next
						needShrink = true
						break
					}
				}
				return err
			}
		}
		if !needShrink {
			return nil
		}
	}
	return errors.New("tuic: datagram payload exceeds path MTU")
}

const (
	Version byte = 0x05

	CmdAuthenticate byte = 0x00
	CmdConnect      byte = 0x01
	CmdPacket       byte = 0x02
	CmdDissociate   byte = 0x03
	CmdHeartbeat    byte = 0x04

	AddrNone   byte = 0xFF
	AddrDomain byte = 0x00
	AddrIPv4   byte = 0x01
	AddrIPv6   byte = 0x02
)

// ParseUUID 解析 32 位十六进制（允许连字符）标准 UUID 为 16 字节数组。
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "-", "")))
	if len(clean) != 32 {
		return out, errors.New("tuic: invalid UUID length")
	}
	for i := 0; i < 16; i++ {
		hi, ok1 := unhex(clean[2*i])
		lo, ok2 := unhex(clean[2*i+1])
		if !ok1 || !ok2 {
			return out, errors.New("tuic: invalid UUID hex")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

// ExportAuthToken 按照 TUIC v5 规范利用活跃 TLS 会话的 ExportKeyingMaterial 派生 32 字节认证密钥。
func ExportAuthToken(state tls.ConnectionState, uuid [16]byte, password string) ([]byte, error) {
	return state.ExportKeyingMaterial(string(uuid[:]), []byte(password), 32)
}

func appendAddress(dst []byte, target string) ([]byte, error) {
	if target == "" {
		return append(dst, AddrNone), nil
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 0 || pNum > 65535 {
		return nil, errors.New("tuic: invalid target port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			dst = append(dst, AddrIPv4)
			dst = append(dst, v4...)
			return binary.BigEndian.AppendUint16(dst, uint16(pNum)), nil
		}
		v6 := ip.To16()
		dst = append(dst, AddrIPv6)
		dst = append(dst, v6...)
		return binary.BigEndian.AppendUint16(dst, uint16(pNum)), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, errors.New("tuic: invalid target domain")
	}
	dst = append(dst, AddrDomain, byte(len(host)))
	dst = append(dst, host...)
	return binary.BigEndian.AppendUint16(dst, uint16(pNum)), nil
}

func readAddress(r io.Reader) (host string, port uint16, addrLen int, hasAddr bool, err error) {
	var atyp [1]byte
	if _, err = io.ReadFull(r, atyp[:]); err != nil {
		return "", 0, 0, false, err
	}
	switch atyp[0] {
	case AddrNone:
		return "", 0, 1, false, nil
	case AddrDomain:
		var l [1]byte
		if _, err = io.ReadFull(r, l[:]); err != nil {
			return "", 0, 0, false, err
		}
		if l[0] == 0 {
			return "", 0, 0, false, errors.New("tuic: empty domain")
		}
		buf := make([]byte, int(l[0])+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return "", 0, 0, false, err
		}
		return string(buf[:l[0]]), binary.BigEndian.Uint16(buf[l[0]:]), 2 + len(buf), true, nil
	case AddrIPv4:
		var buf [6]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return "", 0, 0, false, err
		}
		return net.IP(buf[:4]).String(), binary.BigEndian.Uint16(buf[4:]), 1 + 6, true, nil
	case AddrIPv6:
		var buf [18]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return "", 0, 0, false, err
		}
		return net.IP(buf[:16]).String(), binary.BigEndian.Uint16(buf[16:]), 1 + 18, true, nil
	default:
		return "", 0, 0, false, fmt.Errorf("tuic: unknown address type 0x%02x", atyp[0])
	}
}

type udpPacketHeader struct {
	assocID   uint16
	pktID     uint16
	fragTotal uint8
	fragID    uint8
	size      uint16
	target    string
	payload   []byte
}

func encodeUDPPacketHeader(assocID, pktID uint16, fragTotal, fragID uint8, size uint16, target string) ([]byte, error) {
	buf := make([]byte, 0, 64)
	buf = append(buf, Version, CmdPacket)
	buf = binary.BigEndian.AppendUint16(buf, assocID)
	buf = binary.BigEndian.AppendUint16(buf, pktID)
	buf = append(buf, fragTotal, fragID)
	buf = binary.BigEndian.AppendUint16(buf, size)
	addrTarget := ""
	if fragID == 0 {
		addrTarget = target
	}
	return appendAddress(buf, addrTarget)
}

func readUDPPacket(r io.Reader) (*udpPacketHeader, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	assocID := binary.BigEndian.Uint16(hdr[0:2])
	pktID := binary.BigEndian.Uint16(hdr[2:4])
	fragTotal := hdr[4]
	fragID := hdr[5]
	size := binary.BigEndian.Uint16(hdr[6:8])
	if fragTotal == 0 || fragID >= fragTotal || size > 65507 {
		return nil, errors.New("tuic: invalid packet fragment metadata")
	}
	host, port, _, hasAddr, err := readAddress(r)
	if err != nil {
		return nil, err
	}
	target := ""
	if hasAddr {
		target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &udpPacketHeader{
		assocID:   assocID,
		pktID:     pktID,
		fragTotal: fragTotal,
		fragID:    fragID,
		size:      size,
		target:    target,
		payload:   payload,
	}, nil
}

type fragKey struct {
	assocID uint16
	pktID   uint16
}

type fragEntry struct {
	created   time.Time
	fragTotal uint8
	target    string
	frags     [][]byte
	received  int
	totalLen  int
}

type fragReassembler struct {
	mu      sync.Mutex
	entries map[fragKey]*fragEntry
}

func newFragReassembler() *fragReassembler {
	return &fragReassembler{entries: make(map[fragKey]*fragEntry)}
}

func (f *fragReassembler) push(pkt *udpPacketHeader) (target string, payload []byte, ok bool) {
	if pkt.fragTotal == 1 {
		if pkt.target == "" {
			return "", nil, false
		}
		return pkt.target, pkt.payload, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if len(f.entries) >= 256 {
		for k, e := range f.entries {
			if now.Sub(e.created) > 10*time.Second {
				delete(f.entries, k)
			}
		}
		if len(f.entries) >= 256 {
			clear(f.entries)
		}
	}
	key := fragKey{assocID: pkt.assocID, pktID: pkt.pktID}
	entry := f.entries[key]
	if entry == nil || entry.fragTotal != pkt.fragTotal {
		entry = &fragEntry{
			created:   now,
			fragTotal: pkt.fragTotal,
			frags:     make([][]byte, pkt.fragTotal),
		}
		f.entries[key] = entry
	}
	if pkt.fragID == 0 && pkt.target != "" {
		entry.target = pkt.target
	}
	if entry.frags[pkt.fragID] == nil {
		if entry.totalLen+len(pkt.payload) > 65507 {
			delete(f.entries, key)
			return "", nil, false
		}
		entry.frags[pkt.fragID] = pkt.payload
		entry.received++
		entry.totalLen += len(pkt.payload)
	}
	if entry.received < int(entry.fragTotal) {
		return "", nil, false
	}
	delete(f.entries, key)
	if entry.target == "" {
		return "", nil, false
	}
	out := make([]byte, 0, entry.totalLen)
	for _, part := range entry.frags {
		out = append(out, part...)
	}
	return entry.target, out, true
}
