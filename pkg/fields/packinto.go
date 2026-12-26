package fields

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// PackInto writes the serialized value directly into buf starting at offset 0.
// Returns the number of bytes written. PackInto returns an error instead of
// truncating or panicking when buf is too short.

func packStringOrBytesInto(buf []byte, name string, val any) (int, error) {
	switch v := val.(type) {
	case string:
		if err := validateSize(name, buf, len(v)); err != nil {
			return 0, err
		}
		return copy(buf, v), nil
	case []byte:
		if err := validateSize(name, buf, len(v)); err != nil {
			return 0, err
		}
		return copy(buf, v), nil
	default:
		return 0, fmt.Errorf("fields: %s expects string or []byte, got %T", name, val)
	}
}

func (f *ByteField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 1); err != nil {
		return 0, err
	}
	v, ok := val.(uint8)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint8, got %T", f.name, val)
	}
	buf[0] = v
	return 1, nil
}

func (f *ShortField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 2); err != nil {
		return 0, err
	}
	v, ok := val.(uint16)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint16, got %T", f.name, val)
	}
	binary.BigEndian.PutUint16(buf, v)
	return 2, nil
}

func (f *LEShortField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 2); err != nil {
		return 0, err
	}
	v, ok := val.(uint16)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint16, got %T", f.name, val)
	}
	binary.LittleEndian.PutUint16(buf, v)
	return 2, nil
}

func (f *ThreeBytesField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 3); err != nil {
		return 0, err
	}
	v, ok := val.(uint32)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint32, got %T", f.name, val)
	}
	if v > 0xFFFFFF {
		return 0, fmt.Errorf("fields: %s value %d exceeds 3 bytes", f.name, v)
	}
	buf[0] = byte(v >> 16)
	buf[1] = byte(v >> 8)
	buf[2] = byte(v)
	return 3, nil
}

func (f *IntField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 4); err != nil {
		return 0, err
	}
	v, ok := val.(uint32)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint32, got %T", f.name, val)
	}
	binary.BigEndian.PutUint32(buf, v)
	return 4, nil
}

func (f *SignedIntField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 4); err != nil {
		return 0, err
	}
	v, ok := val.(int32)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects int32, got %T", f.name, val)
	}
	binary.BigEndian.PutUint32(buf, uint32(v))
	return 4, nil
}

func (f *LEIntField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 4); err != nil {
		return 0, err
	}
	v, ok := val.(uint32)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint32, got %T", f.name, val)
	}
	binary.LittleEndian.PutUint32(buf, v)
	return 4, nil
}

func (f *LongField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 8); err != nil {
		return 0, err
	}
	v, ok := val.(uint64)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint64, got %T", f.name, val)
	}
	binary.BigEndian.PutUint64(buf, v)
	return 8, nil
}

func (f *LELongField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 8); err != nil {
		return 0, err
	}
	v, ok := val.(uint64)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint64, got %T", f.name, val)
	}
	binary.LittleEndian.PutUint64(buf, v)
	return 8, nil
}

func bitMask(fname string, bitSize uint8) (uint8, error) {
	if bitSize < 1 || bitSize > 8 {
		return 0, fmt.Errorf("fields: %s invalid bit size %d (want 1-8)", fname, bitSize)
	}
	return uint8((uint16(1) << bitSize) - 1), nil
}

func (f *BitField) PackInto(buf []byte, val any) (int, error) {
	mask, err := bitMask(f.name, f.bitSize)
	if err != nil {
		return 0, err
	}
	if err := validateSize(f.name, buf, 1); err != nil {
		return 0, err
	}
	v, ok := val.(uint8)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects uint8, got %T", f.name, val)
	}
	if v > mask {
		return 0, fmt.Errorf("fields: %s value %d exceeds %d bits", f.name, v, f.bitSize)
	}
	buf[0] = v & mask
	return 1, nil
}

func macBytes(fname string, val any) ([]byte, error) {
	switch v := val.(type) {
	case net.HardwareAddr:
		if len(v) != 6 {
			return nil, fmt.Errorf("fields: %s MAC must be 6 bytes, got %d", fname, len(v))
		}
		return v, nil
	case string:
		mac, err := net.ParseMAC(v)
		if err != nil {
			return nil, fmt.Errorf("fields: %s invalid MAC %q: %w", fname, v, err)
		}
		if len(mac) != 6 {
			return nil, fmt.Errorf("fields: %s MAC must be 6 bytes, got %d", fname, len(mac))
		}
		return mac, nil
	case []byte:
		if len(v) != 6 {
			return nil, fmt.Errorf("fields: %s MAC must be 6 bytes, got %d", fname, len(v))
		}
		return v, nil
	default:
		return nil, fmt.Errorf("fields: %s expects net.HardwareAddr, string, or []byte, got %T", fname, val)
	}
}

func (f *MACField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, 6); err != nil {
		return 0, err
	}
	if s, ok := val.(string); ok && parseMAC6(buf, s) {
		return 6, nil
	}
	mac, err := macBytes(f.name, val)
	if err != nil {
		return 0, err
	}
	copy(buf, mac)
	return 6, nil
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func parseMACByte(s string, i int) (byte, bool) {
	hi, ok := hexNibble(s[i])
	if !ok {
		return 0, false
	}
	lo, ok := hexNibble(s[i+1])
	if !ok {
		return 0, false
	}
	return hi<<4 | lo, true
}

// parseMAC6 handles the common six-byte MAC string forms without allocating.
// Other inputs fall back to net.ParseMAC to preserve its exact error behavior.
func parseMAC6(buf []byte, s string) bool {
	var offsets [6]int
	switch len(s) {
	case 12:
		for i := range 6 {
			offsets[i] = i * 2
		}
	case 17:
		sep := s[2]
		if sep != ':' && sep != '-' {
			return false
		}
		for i := range 5 {
			if s[i*3+2] != sep {
				return false
			}
		}
		for i := range 6 {
			offsets[i] = i * 3
		}
	case 14:
		if s[4] != '.' || s[9] != '.' {
			return false
		}
		offsets = [6]int{0, 2, 5, 7, 10, 12}
	default:
		return false
	}
	var parsed [6]byte
	for i := range 6 {
		b, ok := parseMACByte(s, offsets[i])
		if !ok {
			return false
		}
		parsed[i] = b
	}
	copy(buf, parsed[:])
	return true
}

// Keep parsed addresses local when packing directly into a wire buffer.
func packIP(buf []byte, name string, val any, size int) (int, error) {
	if err := validateSize(name, buf, size); err != nil {
		return 0, err
	}
	switch v := val.(type) {
	case net.IP:
		if size == net.IPv4len {
			if ip := v.To4(); ip != nil {
				copy(buf, ip)
				return size, nil
			}
		} else if len(v) == net.IPv4len {
			// Match net.IP.To16 without allocating for four-byte addresses.
			clear(buf[:10])
			buf[10], buf[11] = 0xff, 0xff
			copy(buf[12:], v)
			return size, nil
		} else if ip := v.To16(); ip != nil {
			copy(buf, ip)
			return size, nil
		}
	case string:
		addr, err := netip.ParseAddr(v)
		if err == nil && addr.Zone() == "" {
			if size == net.IPv4len && (addr.Is4() || addr.Is4In6()) {
				ip := addr.As4()
				copy(buf, ip[:])
				return size, nil
			}
			if size == net.IPv6len {
				ip := addr.As16()
				copy(buf, ip[:])
				return size, nil
			}
		}
	case []byte:
		if size == net.IPv6len && len(v) == size {
			copy(buf, v)
			return size, nil
		}
	}
	return 0, fmt.Errorf("fields: %s invalid %d-byte IP address %v", name, size, val)
}

func (f *IPField) PackInto(buf []byte, val any) (int, error) {
	return packIP(buf, f.name, val, net.IPv4len)
}
func (f *IPv6Field) PackInto(buf []byte, val any) (int, error) {
	return packIP(buf, f.name, val, net.IPv6len)
}

func (f *StrField) PackInto(buf []byte, val any) (int, error) {
	return packStringOrBytesInto(buf, f.name, val)
}

func (f *StrLenField) PackInto(buf []byte, val any) (int, error) {
	return packStringOrBytesInto(buf, f.name, val)
}

func (f *StrFixedField) PackInto(buf []byte, val any) (int, error) {
	if err := validateSize(f.name, buf, f.size); err != nil {
		return 0, err
	}
	n, err := packStringOrBytesInto(buf[:f.size], f.name, val)
	if err != nil {
		return 0, err
	}
	clear(buf[n:f.size])
	return f.size, nil
}

func (f *PacketField) PackInto(buf []byte, val any) (int, error) {
	v, ok := val.([]byte)
	if !ok {
		return 0, fmt.Errorf("fields: %s expects []byte for sub-packet, got %T", f.name, val)
	}
	if err := validateSize(f.name, buf, len(v)); err != nil {
		return 0, err
	}
	copy(buf, v)
	return len(v), nil
}

func (f *ConditionalField) PackInto(buf []byte, val any) (int, error) {
	if pi, ok := f.Field.(interface {
		PackInto([]byte, any) (int, error)
	}); ok {
		n, err := pi.PackInto(buf, val)
		if err != nil {
			return 0, err
		}
		if n < 0 || n > len(buf) {
			return 0, fmt.Errorf("fields: %s packed invalid byte count %d for buffer of %d", f.Name(), n, len(buf))
		}
		return n, nil
	}
	b, err := f.Field.Pack(val)
	if err != nil {
		return 0, err
	}
	if err := validateSize(f.Name(), buf, len(b)); err != nil {
		return 0, err
	}
	copy(buf, b)
	return len(b), nil
}
