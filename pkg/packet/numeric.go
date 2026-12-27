package packet

import (
	"encoding/binary"
	"fmt"

	"github.com/smallnest/goscapy/pkg/fields"
)

type numKind uint8

const (
	numNone numKind = iota
	numUint8
	numUint16
	numUint16LE
	numUint24
	numUint32
	numUint32LE
	numInt32
	numUint64
	numUint64LE
)

func numericKind(f fields.Field) numKind {
	switch f.(type) {
	case *fields.ByteField, *fields.XByteField:
		return numUint8
	case *fields.ShortField:
		return numUint16
	case *fields.LEShortField:
		return numUint16LE
	case *fields.ThreeBytesField:
		return numUint24
	case *fields.IntField:
		return numUint32
	case *fields.LEIntField:
		return numUint32LE
	case *fields.SignedIntField:
		return numInt32
	case *fields.LongField:
		return numUint64
	case *fields.LELongField:
		return numUint64LE
	default:
		return numNone
	}
}

func numericWireSize(kind numKind) int {
	switch kind {
	case numUint8:
		return 1
	case numUint16, numUint16LE:
		return 2
	case numUint24:
		return 3
	case numUint32, numUint32LE, numInt32:
		return 4
	case numUint64, numUint64LE:
		return 8
	default:
		return 0
	}
}

func fitsUint(kind numKind, value uint64) bool {
	switch kind {
	case numUint8:
		return value <= 0xff
	case numUint16, numUint16LE:
		return value <= 0xffff
	case numUint24:
		return value <= 0xffffff
	case numUint32, numUint32LE:
		return value <= 0xffffffff
	case numUint64, numUint64LE:
		return true
	default:
		return false
	}
}

// numericBits accepts only the canonical Go type produced by the field's
// Unpack method. Other types remain generic values so Get preserves them.
func numericBits(kind numKind, value any) (uint64, bool) {
	switch kind {
	case numUint8:
		v, ok := value.(uint8)
		return uint64(v), ok
	case numUint16, numUint16LE:
		v, ok := value.(uint16)
		return uint64(v), ok
	case numUint24:
		v, ok := value.(uint32)
		return uint64(v), ok && v <= 0xFFFFFF
	case numUint32, numUint32LE:
		v, ok := value.(uint32)
		return uint64(v), ok
	case numInt32:
		v, ok := value.(int32)
		return uint64(uint32(v)), ok
	case numUint64, numUint64LE:
		v, ok := value.(uint64)
		return v, ok
	default:
		return 0, false
	}
}

func numberValue(kind numKind, bits uint64) any {
	switch kind {
	case numUint8:
		return uint8(bits)
	case numUint16, numUint16LE:
		return uint16(bits)
	case numUint24, numUint32, numUint32LE:
		return uint32(bits)
	case numInt32:
		return int32(uint32(bits))
	case numUint64, numUint64LE:
		return bits
	default:
		return nil
	}
}

func typedNumber[T any](kind numKind, bits uint64) (T, bool) {
	var result T
	if _, exact := numericBits(kind, result); !exact {
		if any(result) != nil {
			return result, false
		}
		value, ok := numberValue(kind, bits).(T)
		return value, ok
	}
	switch out := any(&result).(type) {
	case *uint8:
		*out = uint8(bits)
	case *uint16:
		*out = uint16(bits)
	case *uint32:
		*out = uint32(bits)
	case *int32:
		*out = int32(bits)
	case *uint64:
		*out = bits
	}
	return result, true
}

func parseNumeric(f fields.Field, kind numKind, b []byte) (uint64, int, error) {
	size := numericWireSize(kind)
	if len(b) < size {
		return 0, 0, fmt.Errorf("fields: %s needs %d bytes, got %d", f.Name(), size, len(b))
	}
	switch kind {
	case numUint8:
		return uint64(b[0]), 1, nil
	case numUint16:
		return uint64(binary.BigEndian.Uint16(b[:2])), 2, nil
	case numUint16LE:
		return uint64(binary.LittleEndian.Uint16(b[:2])), 2, nil
	case numUint24:
		return uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2]), 3, nil
	case numUint32:
		return uint64(binary.BigEndian.Uint32(b[:4])), 4, nil
	case numUint32LE:
		return uint64(binary.LittleEndian.Uint32(b[:4])), 4, nil
	case numInt32:
		return uint64(binary.BigEndian.Uint32(b[:4])), 4, nil
	case numUint64:
		return binary.BigEndian.Uint64(b[:8]), 8, nil
	case numUint64LE:
		return binary.LittleEndian.Uint64(b[:8]), 8, nil
	default:
		return 0, 0, fmt.Errorf("fields: %s has unsupported numeric kind", f.Name())
	}
}

func packNumeric(f fields.Field, buf []byte, kind numKind, bits uint64) (int, error) {
	size := numericWireSize(kind)
	if len(buf) < size {
		return 0, fmt.Errorf("fields: %s needs %d bytes, got %d", f.Name(), size, len(buf))
	}
	switch kind {
	case numUint8:
		buf[0] = byte(bits)
	case numUint16:
		binary.BigEndian.PutUint16(buf[:2], uint16(bits))
	case numUint16LE:
		binary.LittleEndian.PutUint16(buf[:2], uint16(bits))
	case numUint24:
		if bits > 0xFFFFFF {
			return 0, fmt.Errorf("fields: %s value %d exceeds 3 bytes", f.Name(), bits)
		}
		buf[0] = byte(bits >> 16)
		buf[1] = byte(bits >> 8)
		buf[2] = byte(bits)
	case numUint32, numInt32:
		binary.BigEndian.PutUint32(buf[:4], uint32(bits))
	case numUint32LE:
		binary.LittleEndian.PutUint32(buf[:4], uint32(bits))
	case numUint64:
		binary.BigEndian.PutUint64(buf[:8], bits)
	case numUint64LE:
		binary.LittleEndian.PutUint64(buf[:8], bits)
	default:
		return 0, fmt.Errorf("fields: %s has unsupported numeric kind", f.Name())
	}
	return size, nil
}
