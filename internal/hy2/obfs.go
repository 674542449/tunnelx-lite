package hy2

import (
	"crypto/rand"
	"net"

	"golang.org/x/crypto/blake2b"
)

const salamanderSaltLen = 8

// newSalamanderPacketConn 使用 Hysteria 2 Salamander 算法（8 字节随机盐 + BLAKE2b-256 密钥流 XOR）
// 对底层 UDP 数据报进行逐包混淆。
func newSalamanderPacketConn(inner net.PacketConn, password string) net.PacketConn {
	return &salamanderPacketConn{
		PacketConn: inner,
		psk:        []byte(password),
	}
}

type salamanderPacketConn struct {
	net.PacketConn
	psk []byte
}

func (c *salamanderPacketConn) keystreamXOR(dst, src, salt []byte) {
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(c.psk)
	_, _ = h.Write(salt)
	var sum [32]byte
	key := h.Sum(sum[:0])
	for i, b := range src {
		dst[i] = b ^ key[i%len(key)]
	}
}

func (c *salamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, salamanderSaltLen+len(p))
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= salamanderSaltLen {
			continue
		}
		payloadLen := n - salamanderSaltLen
		c.keystreamXOR(p[:payloadLen], buf[salamanderSaltLen:n], buf[:salamanderSaltLen])
		return payloadLen, addr, nil
	}
}

func (c *salamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	out := make([]byte, salamanderSaltLen+len(p))
	if _, err := rand.Read(out[:salamanderSaltLen]); err != nil {
		return 0, err
	}
	c.keystreamXOR(out[salamanderSaltLen:], p, out[:salamanderSaltLen])
	_, err := c.PacketConn.WriteTo(out, addr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
