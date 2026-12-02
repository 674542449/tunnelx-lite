package warp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	frameOpenTCP byte = 0x01
	frameOpenAck byte = 0x02
	frameData    byte = 0x03
	frameWindow  byte = 0x04
	frameReset   byte = 0x05
	frameOpenUDP byte = 0x06
	frameUDP     byte = 0x07
	framePing    byte = 0x08
	framePong    byte = 0x09
	frameGoAway  byte = 0x0A

	openFlagWaitAck byte = 1 << 0
	dataFlagFIN     byte = 1 << 0

	// OpenStatusOK 等状态码用于同步模式（waitAck）返回精确的目标拨号结果。
	OpenStatusOK         byte = 0x00
	OpenStatusForbidden  byte = 0x01
	OpenStatusBadGateway byte = 0x02
	OpenStatusTimeout    byte = 0x03

	maxFrameTargetLen = 512
	maxDataChunkLen   = 32768
	maxUDPPayloadLen  = 65000
)

// OpenStreamError 表示服务端在建立目标连接阶段返回的明确拒绝状态（如 403 私网拦截 / 502 / 504）。
type OpenStreamError struct {
	Status byte
}

func (e *OpenStreamError) Error() string {
	switch e.Status {
	case OpenStatusForbidden:
		return "target forbidden by server policy"
	case OpenStatusTimeout:
		return "target dial timeout"
	default:
		return fmt.Sprintf("target open failed (status=%d)", e.Status)
	}
}

type parsedFrame struct {
	typ      byte
	streamID uint32
	flags    byte
	status   byte
	window   uint32
	pingID   uint64
	target   string
	data     []byte
}

func appendOpenTCPFrame(dst []byte, streamID uint32, waitAck bool, target string, initData []byte) []byte {
	var flags byte
	if waitAck {
		flags |= openFlagWaitAck
	}
	dst = append(dst, frameOpenTCP)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = append(dst, flags)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(target)))
	dst = append(dst, target...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(initData)))
	dst = append(dst, initData...)
	return dst
}

func appendOpenAckFrame(dst []byte, streamID uint32, status byte) []byte {
	dst = append(dst, frameOpenAck)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = append(dst, status)
	return dst
}

func appendDataFrame(dst []byte, streamID uint32, fin bool, data []byte) []byte {
	var flags byte
	if fin {
		flags |= dataFlagFIN
	}
	dst = append(dst, frameData)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = append(dst, flags)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	dst = append(dst, data...)
	return dst
}

func appendWindowFrame(dst []byte, streamID uint32, delta uint32) []byte {
	dst = append(dst, frameWindow)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = binary.BigEndian.AppendUint32(dst, delta)
	return dst
}

func appendResetFrame(dst []byte, streamID uint32) []byte {
	dst = append(dst, frameReset)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	return dst
}

func appendOpenUDPFrame(dst []byte, streamID uint32, target string) []byte {
	dst = append(dst, frameOpenUDP)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(target)))
	dst = append(dst, target...)
	return dst
}

func appendUDPFrame(dst []byte, streamID uint32, pkt []byte) []byte {
	dst = append(dst, frameUDP)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(pkt)))
	dst = append(dst, pkt...)
	return dst
}

func appendPingFrame(dst []byte, typ byte, pingID uint64) []byte {
	dst = append(dst, typ)
	dst = binary.BigEndian.AppendUint64(dst, pingID)
	return dst
}

func appendGoAwayFrame(dst []byte) []byte {
	return append(dst, frameGoAway)
}

func walkFrames(buf []byte, fn func(parsedFrame) error) error {
	for len(buf) > 0 {
		typ := buf[0]
		buf = buf[1:]
		switch typ {
		case frameOpenTCP:
			if len(buf) < 7 {
				return errors.New("short frameOpenTCP")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			flags := buf[4]
			tlen := int(binary.BigEndian.Uint16(buf[5:7]))
			buf = buf[7:]
			if tlen == 0 || tlen > maxFrameTargetLen || len(buf) < tlen+2 {
				return errors.New("invalid frameOpenTCP target")
			}
			target := string(buf[:tlen])
			dlen := int(binary.BigEndian.Uint16(buf[tlen : tlen+2]))
			buf = buf[tlen+2:]
			if len(buf) < dlen {
				return errors.New("short frameOpenTCP initData")
			}
			var initCopy []byte
			if dlen > 0 {
				initCopy = append([]byte(nil), buf[:dlen]...)
			}
			buf = buf[dlen:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, flags: flags, target: target, data: initCopy}); err != nil {
				return err
			}

		case frameOpenAck:
			if len(buf) < 5 {
				return errors.New("short frameOpenAck")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			st := buf[4]
			buf = buf[5:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, status: st}); err != nil {
				return err
			}

		case frameData:
			if len(buf) < 7 {
				return errors.New("short frameData")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			flags := buf[4]
			dlen := int(binary.BigEndian.Uint16(buf[5:7]))
			buf = buf[7:]
			if len(buf) < dlen {
				return errors.New("short frameData payload")
			}
			var dataCopy []byte
			if dlen > 0 {
				dataCopy = append([]byte(nil), buf[:dlen]...)
			}
			buf = buf[dlen:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, flags: flags, data: dataCopy}); err != nil {
				return err
			}

		case frameWindow:
			if len(buf) < 8 {
				return errors.New("short frameWindow")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			delta := binary.BigEndian.Uint32(buf[4:8])
			buf = buf[8:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, window: delta}); err != nil {
				return err
			}

		case frameReset:
			if len(buf) < 4 {
				return errors.New("short frameReset")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			buf = buf[4:]
			if err := fn(parsedFrame{typ: typ, streamID: sid}); err != nil {
				return err
			}

		case frameOpenUDP:
			if len(buf) < 6 {
				return errors.New("short frameOpenUDP")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			tlen := int(binary.BigEndian.Uint16(buf[4:6]))
			buf = buf[6:]
			if tlen == 0 || tlen > maxFrameTargetLen || len(buf) < tlen {
				return errors.New("invalid frameOpenUDP target")
			}
			target := string(buf[:tlen])
			buf = buf[tlen:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, target: target}); err != nil {
				return err
			}

		case frameUDP:
			if len(buf) < 6 {
				return errors.New("short frameUDP")
			}
			sid := binary.BigEndian.Uint32(buf[0:4])
			plen := int(binary.BigEndian.Uint16(buf[4:6]))
			buf = buf[6:]
			if len(buf) < plen {
				return errors.New("short frameUDP payload")
			}
			pktCopy := append([]byte(nil), buf[:plen]...)
			buf = buf[plen:]
			if err := fn(parsedFrame{typ: typ, streamID: sid, data: pktCopy}); err != nil {
				return err
			}

		case framePing, framePong:
			if len(buf) < 8 {
				return errors.New("short framePing/Pong")
			}
			id := binary.BigEndian.Uint64(buf[0:8])
			buf = buf[8:]
			if err := fn(parsedFrame{typ: typ, pingID: id}); err != nil {
				return err
			}

		case frameGoAway:
			if err := fn(parsedFrame{typ: typ}); err != nil {
				return err
			}

		default:
			return fmt.Errorf("unknown TXWarp frame type 0x%02x", typ)
		}
	}
	return nil
}
