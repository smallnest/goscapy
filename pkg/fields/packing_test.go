package fields

import (
	"bytes"
	"fmt"
	"testing"
)

type packIntoFieldCase struct {
	name  string
	field interface {
		Field
		PackInto([]byte, any) (int, error)
	}
	val any
}

func packIntoTestCases() []packIntoFieldCase {
	return []packIntoFieldCase{
		{"byte", NewByteField("byte", 0), uint8(0xab)},
		{"short", NewShortField("short", 0), uint16(0xabcd)},
		{"le_short", NewLEShortField("le_short", 0), uint16(0xabcd)},
		{"three_bytes", NewThreeBytesField("three", 0), uint32(0xabcdef)},
		{"int", NewIntField("int", 0), uint32(0x12345678)},
		{"signed_int", NewSignedIntField("signed", 0), int32(-2)},
		{"le_int", NewLEIntField("le_int", 0), uint32(0x12345678)},
		{"long", NewLongField("long", 0), uint64(0x123456789abcdef0)},
		{"le_long", NewLELongField("le_long", 0), uint64(0x123456789abcdef0)},
		{"bit", NewBitField("bit", 0, 3), uint8(5)},
		{"mac", NewMACField("mac", nil), "01:02:03:04:05:06"},
		{"ipv4", NewIPField("ipv4", nil), "192.0.2.1"},
		{"ipv6", NewIPv6Field("ipv6", nil), "2001:db8::1"},
		{"string", NewStrField("str", ""), "payload"},
		{"len_string", NewStrLenField("len", "", "len_field"), []byte("payload")},
		{"fixed_string", NewStrFixedField("fixed", 8, nil), "abc"},
		{"packet", NewPacketField("packet", "Raw"), []byte{1, 2, 3, 4}},
		{"conditional", NewConditionalField(NewShortField("cond", 0), func(map[string]any) bool { return true }), uint16(7)},
	}
}

func TestPackIntoMatchesPack(t *testing.T) {
	for _, tc := range packIntoTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			packed, err := tc.field.Pack(tc.val)
			if err != nil {
				t.Fatalf("Pack: %v", err)
			}
			buf := bytes.Repeat([]byte{0xcc}, len(packed)+4)
			n, err := tc.field.PackInto(buf, tc.val)
			if err != nil {
				t.Fatalf("PackInto: %v", err)
			}
			if n != len(packed) || n > len(buf) {
				t.Fatalf("PackInto wrote %d bytes, Pack made %d", n, len(packed))
			}
			if !bytes.Equal(buf[:n], packed) {
				t.Fatalf("PackInto = %x, Pack = %x", buf[:n], packed)
			}
			for i, b := range buf[n:] {
				if b != 0xcc {
					t.Fatalf("PackInto wrote past result at byte %d: %x", n+i, b)
				}
			}
		})
	}
}

func TestPackIntoRejectsTruncatedBuffers(t *testing.T) {
	for _, tc := range packIntoTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			packed, err := tc.field.Pack(tc.val)
			if err != nil {
				t.Fatal(err)
			}
			if len(packed) == 0 {
				t.Fatal("test value must encode to at least one byte")
			}
			buf := bytes.Repeat([]byte{0xaa}, len(packed)-1)
			if _, err := tc.field.PackInto(buf, tc.val); err == nil {
				t.Fatal("PackInto accepted a truncated buffer")
			}
			if !bytes.Equal(buf, bytes.Repeat([]byte{0xaa}, len(buf))) {
				t.Fatalf("PackInto modified buffer on error: %x", buf)
			}
		})
	}
}

func TestPackIntoRejectsInvalidInput(t *testing.T) {
	mac := NewMACField("mac", nil)
	if _, err := mac.Pack("01:02:03:04:05:06:07:08"); err == nil {
		t.Fatal("Pack accepted an 8-byte MAC for a 6-byte field")
	}
	buf := []byte{0, 0, 0, 0, 0, 0}
	if _, err := mac.PackInto(buf, "01:02:03:04:05:06:07:08"); err == nil {
		t.Fatal("PackInto accepted an 8-byte MAC for a 6-byte field")
	}
	if !bytes.Equal(buf, make([]byte, 6)) {
		t.Fatalf("PackInto modified buffer after invalid MAC: %x", buf)
	}

	for _, bits := range []uint8{0, 9} {
		f := NewBitField("flags", 0, bits)
		if _, err := f.Pack(uint8(0)); err == nil {
			t.Fatalf("Pack accepted %d-bit field", bits)
		}
		if _, err := f.PackInto(make([]byte, 1), uint8(0)); err == nil {
			t.Fatalf("PackInto accepted %d-bit field", bits)
		}
		if _, _, err := f.Unpack([]byte{0}); err == nil {
			t.Fatalf("Unpack accepted %d-bit field", bits)
		}
	}

	fixed := NewStrFixedField("bad_size", -1, nil)
	if _, err := fixed.Pack("x"); err == nil {
		t.Fatal("Pack accepted a negative fixed size")
	}
	if _, err := fixed.PackInto(make([]byte, 1), "x"); err == nil {
		t.Fatal("PackInto accepted a negative fixed size")
	}
	if _, _, err := fixed.Unpack(nil); err == nil {
		t.Fatal("Unpack accepted a negative fixed size")
	}
}

func TestUnpackRejectsTruncatedBuffers(t *testing.T) {
	cases := []struct {
		name  string
		field Field
		data  []byte
	}{
		{"byte", NewByteField("byte", 0), nil},
		{"short", NewShortField("short", 0), []byte{1}},
		{"le_short", NewLEShortField("le_short", 0), []byte{1}},
		{"three_bytes", NewThreeBytesField("three", 0), []byte{1, 2}},
		{"int", NewIntField("int", 0), make([]byte, 3)},
		{"signed_int", NewSignedIntField("signed", 0), make([]byte, 3)},
		{"le_int", NewLEIntField("le_int", 0), make([]byte, 3)},
		{"long", NewLongField("long", 0), make([]byte, 7)},
		{"le_long", NewLELongField("le_long", 0), make([]byte, 7)},
		{"bit", NewBitField("bit", 0, 3), nil},
		{"mac", NewMACField("mac", nil), make([]byte, 5)},
		{"ipv4", NewIPField("ipv4", nil), make([]byte, 3)},
		{"ipv6", NewIPv6Field("ipv6", nil), make([]byte, 15)},
		{"fixed_string", NewStrFixedField("fixed", 4, nil), make([]byte, 3)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, n, err := tc.field.Unpack(tc.data); err == nil {
				t.Fatalf("Unpack accepted %d bytes and consumed %d", len(tc.data), n)
			}
		})
	}
}

type packOnlyField struct{ Desc }

func (f *packOnlyField) Pack(any) ([]byte, error) {
	return []byte{1, 2, 3, 4}, nil
}

func (f *packOnlyField) Unpack([]byte) (any, int, error) {
	return nil, 0, fmt.Errorf("not implemented")
}

func TestConditionalFieldPackIntoFallbackChecksSize(t *testing.T) {
	f := NewConditionalField(&packOnlyField{Desc: Desc{name: "fallback"}}, func(map[string]any) bool { return true })
	if _, err := f.PackInto(make([]byte, 3), nil); err == nil {
		t.Fatal("fallback PackInto accepted a truncated buffer")
	}
	if _, err := f.PackInto(make([]byte, 4), nil); err != nil {
		t.Fatalf("fallback PackInto rejected a sufficient buffer: %v", err)
	}
}
