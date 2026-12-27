package packet

import (
	"bytes"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
)

func allNumericFields() []fields.Field {
	return []fields.Field{
		fields.NewByteField("u8", 7),
		fields.NewXByteField("x8", 0xaa),
		fields.NewShortField("u16", 0x1234),
		fields.NewLEShortField("u16le", 0x2345),
		fields.NewThreeBytesField("u24", 0x123456),
		fields.NewIntField("u32", 0x89abcdef),
		fields.NewLEIntField("u32le", 0x89abcdef),
		fields.NewSignedIntField("i32", -123456),
		fields.NewLongField("u64", 0x123456789abcdef0),
		fields.NewLELongField("u64le", 0x123456789abcdef0),
	}
}

func checkTypedField[T comparable](test *testing.T, layer *Layer, name string, want T) {
	test.Helper()
	if got, ok := Field[T](layer, name); !ok || got != want {
		test.Fatalf("%s: got %v, %v; want %v", name, got, ok, want)
	}
}

func TestTypedField(t *testing.T) {
	layer := NewLayerFactory("test", allNumericFields)()
	checkTypedField(t, layer, "u8", uint8(7))
	checkTypedField(t, layer, "u16le", uint16(0x2345))
	checkTypedField(t, layer, "u24", uint32(0x123456))
	checkTypedField(t, layer, "u32", uint32(0x89abcdef))
	checkTypedField(t, layer, "i32", int32(-123456))
	checkTypedField(t, layer, "u64le", uint64(0x123456789abcdef0))
	checkTypedField[any](t, layer, "u16", uint16(0x1234))
	type port uint16
	if value, ok := Field[port](layer, "u16"); ok || value != 0 {
		t.Fatalf("unexpected conversion to named type: %v, %v", value, ok)
	}
	if err := layer.Set("u16", port(9000)); err != nil {
		t.Fatal(err)
	}
	checkTypedField(t, layer, "u16", port(9000))
	if _, ok := Field[uint16](layer, "u16"); ok {
		t.Fatal("numeric read ignored override")
	}
	layer.Fields()
	checkTypedField(t, layer, "u16", port(9000))
	checkTypedField(t, layer, "u32", uint32(0x89abcdef))
}

func TestNumericCompactMatchesDynamic(t *testing.T) {
	defs := allNumericFields()
	compact := NewLayerFactory("test", allNumericFields)()
	dynamic := NewLayer("test", defs)
	if !reflect.DeepEqual(compact.Values(), dynamic.Values()) {
		t.Fatalf("defaults differ:\ncompact=%#v\ndynamic=%#v", compact.Values(), dynamic.Values())
	}

	wire, err := compact.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	want, err := dynamic.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, want) {
		t.Fatalf("wire = %x, want %x", wire, want)
	}

	parsed := NewLayerFactory("test", allNumericFields)()
	parsedDynamic := NewLayer("test", allNumericFields())
	if n, err := parsed.ParseFields(wire); err != nil || n != len(wire) {
		t.Fatalf("ParseFields = %d, %v", n, err)
	}
	if n, err := parsedDynamic.ParseFields(wire); err != nil || n != len(wire) {
		t.Fatalf("dynamic ParseFields = %d, %v", n, err)
	}
	if !reflect.DeepEqual(parsed.Values(), parsedDynamic.Values()) {
		t.Fatalf("parsed values differ:\ncompact=%#v\ndynamic=%#v", parsed.Values(), parsedDynamic.Values())
	}

	updates := []struct {
		name string
		val  any
	}{
		{"u8", uint8(9)},
		{"x8", uint8(0x55)},
		{"u16", uint16(0xbeef)},
		{"u16le", uint16(0xbeef)},
		{"u24", uint32(0xabcdef)},
		{"u32", uint32(0x01020304)},
		{"u32le", uint32(0x01020304)},
		{"i32", int32(-7654321)},
		{"u64", uint64(0xfedcba9876543210)},
		{"u64le", uint64(0xfedcba9876543210)},
	}
	for i, tc := range updates {
		idx := parsed.FieldIndex(tc.name)
		if i%2 == 0 {
			if err := parsed.Set(tc.name, tc.val); err != nil {
				t.Fatal(err)
			}
			if err := parsedDynamic.Set(tc.name, tc.val); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := parsed.SetField(idx, tc.val); err != nil {
				t.Fatal(err)
			}
			if err := parsedDynamic.SetField(idx, tc.val); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := parsed.GetField(idx); err != nil {
			t.Fatal(err)
		} else if !reflect.DeepEqual(got, tc.val) {
			t.Fatalf("%s: GetField = %#v, want %#v", tc.name, got, tc.val)
		}
		if got, err := parsed.Get(tc.name); err != nil {
			t.Fatal(err)
		} else if !reflect.DeepEqual(got, tc.val) {
			t.Fatalf("%s: Get = %#v, want %#v", tc.name, got, tc.val)
		}
	}
	got, err := parsed.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	want, err = parsedDynamic.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("updated wire = %x, want %x", got, want)
	}
	if !reflect.DeepEqual(parsed.Values(), parsedDynamic.Values()) {
		t.Fatalf("updated values differ:\ncompact=%#v\ndynamic=%#v", parsed.Values(), parsedDynamic.Values())
	}
}

func TestNumericNonCanonicalSetPreservesValueAndError(t *testing.T) {
	newPair := func() (*Layer, *Layer) {
		return NewLayerFactory("test", func() []fields.Field {
			return []fields.Field{fields.NewShortField("port", 0)}
		})(), NewLayer("test", []fields.Field{fields.NewShortField("port", 0)})
	}
	compact, dynamic := newPair()
	for _, layer := range []*Layer{compact, dynamic} {
		if err := layer.Set("port", int(8080)); err != nil {
			t.Fatal(err)
		}
		v, err := layer.Get("port")
		if err != nil || v != int(8080) {
			t.Fatalf("Get = %#v, %v", v, err)
		}
	}
	if !reflect.DeepEqual(compact.Values(), dynamic.Values()) {
		t.Fatalf("values differ: %#v vs %#v", compact.Values(), dynamic.Values())
	}
	_, errA := compact.SerializeFields()
	_, errB := dynamic.SerializeFields()
	if errA == nil || errB == nil || !strings.Contains(errA.Error(), "expects uint16") || !strings.Contains(errB.Error(), "expects uint16") {
		t.Fatalf("errors = %v, %v", errA, errB)
	}
}

func TestNumericThreeByteOverflowPreservesError(t *testing.T) {
	define := func() []fields.Field {
		return []fields.Field{fields.NewThreeBytesField("value", 0)}
	}
	compact := NewLayerFactory("test", define)()
	dynamic := NewLayer("test", define())
	for _, layer := range []*Layer{compact, dynamic} {
		if err := layer.Set("value", uint32(0x1000000)); err != nil {
			t.Fatal(err)
		}
	}
	_, errA := compact.SerializeFields()
	_, errB := dynamic.SerializeFields()
	if errA == nil || errB == nil || errA.Error() != errB.Error() || !strings.Contains(errA.Error(), "exceeds 3 bytes") {
		t.Fatalf("errors = %v, %v", errA, errB)
	}
	if !reflect.DeepEqual(compact.Values(), dynamic.Values()) {
		t.Fatalf("values differ: %#v vs %#v", compact.Values(), dynamic.Values())
	}
}

func TestNumericParseShortBufferMatchesDynamic(t *testing.T) {
	def := func() []fields.Field {
		return []fields.Field{
			fields.NewByteField("a", 0),
			fields.NewShortField("b", 0),
			fields.NewLEIntField("c", 0),
		}
	}
	compact := NewLayerFactory("test", def)()
	dynamic := NewLayer("test", def())
	_, errA := compact.ParseFields([]byte{1, 2})
	_, errB := dynamic.ParseFields([]byte{1, 2})
	if errA == nil || errB == nil || errA.Error() != errB.Error() {
		t.Fatalf("errors = %v, %v", errA, errB)
	}
}

func TestNumericCopyAndExposePreserveOverrides(t *testing.T) {
	layer := NewLayerFactory("test", func() []fields.Field {
		return []fields.Field{fields.NewShortField("port", 80)}
	})()
	if err := layer.Set("port", 443); err != nil {
		t.Fatal(err)
	}
	if err := layer.Set("port", int(8080)); err != nil {
		t.Fatal(err)
	}
	copyLayer := layer.Copy()
	exposed := layer.Fields()
	if len(exposed) != 1 {
		t.Fatal("bad field count")
	}
	if v, err := copyLayer.Get("port"); err != nil || v != int(8080) {
		t.Fatalf("copy Get = %#v, %v", v, err)
	}
	if v, err := layer.Get("port"); err != nil || v != int(8080) {
		t.Fatalf("exposed Get = %#v, %v", v, err)
	}
	if err := layer.Set("port", uint16(443)); err != nil {
		t.Fatal(err)
	}
	if v, err := layer.Get("port"); err != nil || v != uint16(443) {
		t.Fatalf("after canonical Set = %#v, %v", v, err)
	}
	if v, err := copyLayer.Get("port"); err != nil || v != int(8080) {
		t.Fatalf("copy changed = %#v, %v", v, err)
	}
}

func TestSetUintMatchesSet(t *testing.T) {
	define := func() []fields.Field {
		return []fields.Field{
			fields.NewByteField("u8", 0),
			fields.NewShortField("u16", 0),
			fields.NewLEShortField("u16le", 0),
			fields.NewThreeBytesField("u24", 0),
			fields.NewIntField("u32", 0),
			fields.NewLEIntField("u32le", 0),
			fields.NewLongField("u64", 0),
			fields.NewLELongField("u64le", 0),
		}
	}
	compact := NewLayerFactory("test", define)()
	dynamic := NewLayer("test", define())
	updates := []struct {
		name string
		val  uint64
	}{
		{"u8", 0xab},
		{"u16", 0x1234},
		{"u16le", 0x5678},
		{"u24", 0xabcdef},
		{"u32", 0x89abcdef},
		{"u32le", 0x01020304},
		{"u64", 0xfedcba9876543210},
		{"u64le", 0x0123456789abcdef},
	}
	for _, tc := range updates {
		if err := compact.SetUint(tc.name, tc.val); err != nil {
			t.Fatal(tc.name, err)
		}
		if err := dynamic.SetUint(tc.name, tc.val); err != nil {
			t.Fatal(tc.name, err)
		}
	}
	if !reflect.DeepEqual(compact.Values(), dynamic.Values()) {
		t.Fatalf("values differ:\ncompact=%#v\ndynamic=%#v", compact.Values(), dynamic.Values())
	}
	got, err := compact.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	want, err := dynamic.SerializeFields()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("wire = %x, want %x", got, want)
	}

	// SetUint must replace a prior non-canonical override.
	if err := compact.Set("u16", int(1)); err != nil {
		t.Fatal(err)
	}
	if err := compact.SetUint("u16", 0xbeef); err != nil {
		t.Fatal(err)
	}
	if v, err := compact.Get("u16"); err != nil || v != uint16(0xbeef) {
		t.Fatalf("Get = %#v, %v", v, err)
	}

	// Exposing mutable definitions switches the layer to dynamic storage.
	compact.Fields()
	if err := compact.SetUint("u16", 0x4321); err != nil {
		t.Fatal(err)
	}
	if v, err := compact.Get("u16"); err != nil || v != uint16(0x4321) {
		t.Fatalf("exposed Get = %#v, %v", v, err)
	}
}

func TestSetUintRejectsInvalidFields(t *testing.T) {
	define := func() []fields.Field {
		return []fields.Field{
			fields.NewByteField("u8", 0),
			fields.NewSignedIntField("i32", 0),
			fields.NewStrField("text", ""),
		}
	}
	for _, layer := range []*Layer{NewLayerFactory("test", define)(), NewLayer("test", define())} {
		if err := layer.SetUint("u8", 0x100); err == nil {
			t.Fatal("accepted overflowing uint8")
		}
		if err := layer.SetUint("i32", 1); err == nil {
			t.Fatal("accepted signed field")
		}
		if err := layer.SetUint("text", 1); err == nil {
			t.Fatal("accepted non-numeric field")
		}
		if err := layer.SetUint("missing", 1); err == nil {
			t.Fatal("accepted missing field")
		}
	}
}

func TestDecodedAddressPackingReflectsMutations(t *testing.T) {
	define := func() []fields.Field {
		return []fields.Field{
			fields.NewMACField("mac", nil),
			fields.NewIPField("ip", nil),
			fields.NewIPv6Field("ip6", nil),
		}
	}
	layer := NewLayerFactory("test", define)()
	raw := []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		0xc0, 0x00, 0x02, 0x01,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
	}
	original := bytes.Clone(raw)
	var slots [4]decodedAddress
	addresses := addressBuffer(slots[:])
	if n, err := layer.parseFields(raw, &addresses); err != nil || n != len(raw) {
		t.Fatalf("parseFields = %d, %v", n, err)
	}
	if got, err := layer.SerializeFields(); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("initial serialization = %x, %v", got, err)
	}

	mac, ok := mustGet(t, layer, "mac").(net.HardwareAddr)
	if !ok {
		t.Fatal("MAC is not net.HardwareAddr")
	}
	ip, ok := mustGet(t, layer, "ip").(net.IP)
	if !ok {
		t.Fatal("IPv4 is not net.IP")
	}
	ip6, ok := mustGet(t, layer, "ip6").(net.IP)
	if !ok {
		t.Fatal("IPv6 is not net.IP")
	}
	mac[0] ^= 0xff
	ip[1] ^= 0xff
	ip6[15] ^= 0xff

	want := bytes.Clone(original)
	want[0] = mac[0]
	want[7] = ip[1]
	want[25] = ip6[15]
	got, err := layer.SerializeFields()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("mutated serialization = %x, %v; want %x", got, err, want)
	}
	if !bytes.Equal(raw, original) {
		t.Fatalf("parsing mutated input: %x", raw)
	}
}

func TestCompactParseFieldsClearsOverrides(t *testing.T) {
	define := func() []fields.Field {
		return []fields.Field{
			fields.NewShortField("port", 80),
			fields.NewMACField("mac", nil),
			fields.NewStrFixedField("tag", 4, []byte("old!")),
		}
	}
	layer := NewLayerFactory("test", define)()
	if err := layer.Set("port", int(8080)); err != nil {
		t.Fatal(err)
	}
	if err := layer.Set("mac", net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}); err != nil {
		t.Fatal(err)
	}
	if err := layer.Set("tag", []byte("old!")); err != nil {
		t.Fatal(err)
	}

	wire := []byte{
		0x01, 0xbb,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
		'n', 'e', 'w', '!',
	}
	if n, err := layer.ParseFields(wire); err != nil || n != len(wire) {
		t.Fatalf("ParseFields = %d, %v", n, err)
	}
	if got, err := layer.Get("port"); err != nil || got != uint16(443) {
		t.Fatalf("port = %#v, %v", got, err)
	}
	if got, err := layer.Get("mac"); err != nil || !bytes.Equal(got.(net.HardwareAddr), wire[2:8]) {
		t.Fatalf("mac = %#v, %v", got, err)
	}
	if got, err := layer.Get("tag"); err != nil || !bytes.Equal(got.([]byte), []byte("new!")) {
		t.Fatalf("tag = %#v, %v", got, err)
	}
	if got, err := layer.SerializeFields(); err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("serialized = %x, %v; want %x", got, err, wire)
	}
}

func mustGet(t *testing.T, layer *Layer, name string) any {
	t.Helper()
	v, err := layer.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
