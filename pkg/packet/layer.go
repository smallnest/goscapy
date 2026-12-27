package packet

import (
	"fmt"
	"io"
	"maps"
	"sync/atomic"

	"github.com/smallnest/goscapy/pkg/fields"
)

// Layer represents a single protocol layer within a network packet.
// It holds the protocol's field definitions and the runtime values for each field.
type Layer struct {
	proto   string
	fields  []fields.Field
	values  map[string]any
	layout  *layout
	nums    [compactNums]uint64
	objs    [compactObjs]any
	exposed atomic.Pointer[Layer]
}

// NewLayer creates a layer for the given protocol name and field list.
// All fields are initialized to their default values.
func NewLayer(proto string, fds []fields.Field) *Layer {
	values := make(map[string]any, len(fds))
	for _, f := range fds {
		// Skip nested conditional fields during defaults — they activate dynamically.
		if cf, ok := f.(*fields.ConditionalField); ok {
			if cf.Active(values) {
				values[f.Name()] = f.DefaultVal()
			}
			continue
		}
		values[f.Name()] = f.DefaultVal()
	}
	return &Layer{proto: proto, fields: fds, values: values}
}

// Proto returns the protocol name (e.g. "Ethernet", "IP").
func (l *Layer) Proto() string { return l.proto }

// Fields returns the layer's field definitions in order.
func (l *Layer) Fields() []fields.Field { return l.expose().fields }

// Get returns the value of a field by name.
func (l *Layer) Get(name string) (any, error) {
	v, ok := l.lookup(name)
	if !ok {
		return nil, fmt.Errorf("packet: layer %s has no field %q", l.proto, name)
	}
	return v, nil
}

// Field reads a layer field without converting its type. A nil layer,
// missing field, or failed type assertion returns the zero value and false.
func Field[T any](layer *Layer, name string) (T, bool) {
	var zero T
	if layer == nil {
		return zero, false
	}
	layer = layer.current()
	if layout := layer.layout; layout != nil {
		index, ok := layout.index[name]
		if !ok {
			return zero, false
		}
		if numeric := layout.numIdx[index]; numeric >= 0 {
			if _, overridden := layer.values[name]; !overridden {
				return typedNumber[T](layout.numKinds[numeric], layer.nums[numeric])
			}
		}
		value, _ := layer.compactValueAt(index)
		result, ok := value.(T)
		return result, ok
	}
	result, ok := layer.values[name].(T)
	return result, ok
}

// Set sets the value of a field by name.
func (l *Layer) Set(name string, val any) error {
	l = l.writable()
	if l.layout != nil {
		if i, ok := l.layout.index[name]; ok {
			l.setCompactField(i, val)
			return nil
		}
		return fmt.Errorf("packet: layer %s has no field %q", l.proto, name)
	}
	if _, ok := l.values[name]; !ok {
		// Allow setting on fields that exist in definitions but weren't
		// pre-populated (ConditionalField that was initially inactive).
		if l.FindField(name) == nil {
			return fmt.Errorf("packet: layer %s has no field %q", l.proto, name)
		}
	}
	l.values[name] = val
	return nil
}

// SetUint sets an unsigned numeric field without boxing the value.
// It returns an error for non-numeric fields, signed fields, or values that
// do not fit the field's wire width.
func (l *Layer) SetUint(name string, value uint64) error {
	l = l.writable()
	if l.layout != nil {
		i, ok := l.layout.index[name]
		if !ok {
			return fmt.Errorf("packet: layer %s has no field %q", l.proto, name)
		}
		ni := l.layout.numIdx[i]
		if ni < 0 || l.layout.numKinds[ni] == numInt32 {
			return fmt.Errorf("packet: layer %s field %q is not an unsigned numeric field", l.proto, name)
		}
		kind := l.layout.numKinds[ni]
		if !fitsUint(kind, value) {
			return fmt.Errorf("packet: layer %s field %q value %d overflows %d bits", l.proto, name, value, numericWireSize(kind)*8)
		}
		l.nums[ni] = value
		if l.values != nil {
			delete(l.values, name)
		}
		return nil
	}
	idx := l.FieldIndex(name)
	if idx < 0 {
		return fmt.Errorf("packet: layer %s has no field %q", l.proto, name)
	}
	kind := numericKind(l.fields[idx])
	if kind == numNone || kind == numInt32 {
		return fmt.Errorf("packet: layer %s field %q is not an unsigned numeric field", l.proto, name)
	}
	if !fitsUint(kind, value) {
		return fmt.Errorf("packet: layer %s field %q value %d overflows %d bits", l.proto, name, value, numericWireSize(kind)*8)
	}
	l.values[name] = numberValue(kind, value)
	return nil
}

// GetField returns the value of a field by its index in the fields list.
func (l *Layer) GetField(idx int) (any, error) {
	l = l.current()
	if idx < 0 || idx >= len(l.fields) {
		return nil, fmt.Errorf("packet: field index %d out of range [0, %d)", idx, len(l.fields))
	}
	v, _ := l.compactValueAt(idx)
	return v, nil
}

// SetField sets a field's value by its index in the fields list.
func (l *Layer) SetField(idx int, val any) error {
	l = l.writable()
	if idx < 0 || idx >= len(l.fields) {
		return fmt.Errorf("packet: field index %d out of range [0, %d)", idx, len(l.fields))
	}
	if l.layout != nil {
		l.setCompactField(idx, val)
		return nil
	}
	return l.Set(l.fields[idx].Name(), val)
}

// Values returns a copy of the current field values.
func (l *Layer) Values() map[string]any {
	l = l.current()
	if l.layout != nil {
		return l.snapshot()
	}
	return maps.Clone(l.values)
}

// Copy duplicates the field map. Definitions and reference-valued fields
// (such as payload slices) are shared. Use DeepCopy for independent values.
func (l *Layer) Copy() *Layer {
	l = l.expose()
	return &Layer{proto: l.proto, fields: l.fields, values: l.Values()}
}

// FindField finds a field definition by name, returning nil if not found.
func (l *Layer) FindField(name string) fields.Field {
	l = l.expose()
	for _, f := range l.fields {
		if f.Name() == name {
			return f
		}
	}
	return nil
}

// FieldIndex returns the index of a field by name, or -1 if not found.
func (l *Layer) FieldIndex(name string) int {
	l = l.current()
	for i, f := range l.fields {
		if f.Name() == name {
			return i
		}
	}
	return -1
}

// Layer returns layer so that layers can be passed directly to stack APIs.
func (layer *Layer) Layer() *Layer { return layer }

// Over stacks upper on top of this layer and returns a Packet.
// Registered bindings are applied: if a BindingRule exists for
// (upper.Proto, this.Proto), this layer's bound field is set automatically.
func (l *Layer) Over(upper *Layer) *Packet {
	return defaultRegistry.Over(l, upper)
}

// ParseFields deserializes raw bytes into field values in definition order.
// It iterates through the layer's fields, calling Unpack on each one to
// extract values from the byte stream. For ConditionalField, the condition
// is evaluated after earlier fields have been parsed.
// Returns the total number of bytes consumed.
func (l *Layer) ParseFields(data []byte) (int, error) {
	return l.parseFields(data, nil)
}

func (l *Layer) parseFields(data []byte, addresses *addressBuffer) (int, error) {
	l = l.writable()
	if len(data) == 0 {
		return 0, nil
	}

	offset := 0
	if layout := l.layout; layout != nil {
		for i, f := range l.fields {
			if layout.addressSizes != nil && addresses != nil {
				if n := layout.addressSizes[i]; n > 0 && n <= len(data)-offset {
					l.objs[layout.objIdx[i]] = addresses.take(data[offset : offset+n])
					if l.values != nil {
						delete(l.values, f.Name())
					}
					offset += n
					continue
				}
			}
			if ni := layout.numIdx[i]; ni >= 0 {
				bits, consumed, err := parseNumeric(f, layout.numKinds[ni], data[offset:])
				if err != nil {
					return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
				}
				l.nums[ni] = bits
				if l.values != nil {
					delete(l.values, f.Name())
				}
				offset += consumed
				continue
			}
			val, consumed, err := f.Unpack(data[offset:])
			if err != nil {
				return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
			}
			if consumed < 0 || consumed > len(data)-offset {
				return offset, fmt.Errorf("packet: %s.%s consumed invalid length %d", l.proto, f.Name(), consumed)
			}
			l.objs[layout.objIdx[i]] = val
			if l.values != nil {
				delete(l.values, f.Name())
			}
			offset += consumed
		}
		return offset, nil
	}
	for _, f := range l.fields {
		// Handle conditional fields: check if active given values parsed so far.
		if cf, ok := f.(*fields.ConditionalField); ok {
			if !cf.Active(l.values) {
				continue
			}
		}

		val, consumed, err := f.Unpack(data[offset:])
		if err != nil {
			return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
		}
		if consumed < 0 || consumed > len(data)-offset {
			return offset, fmt.Errorf("packet: %s.%s consumed invalid length %d", l.proto, f.Name(), consumed)
		}
		l.values[f.Name()] = val
		offset += consumed
	}

	return offset, nil
}

// SerializeFields packs all active fields into bytes in definition order.
// ConditionalField values are only included if Active() returns true.
func (l *Layer) SerializeFields() ([]byte, error) {
	buf := make([]byte, l.WireSize())
	n, err := l.SerializeInto(buf)
	if err != nil || n == 0 {
		return nil, err
	}
	return buf[:n], nil
}

// SerializeInto packs all active fields directly into the provided buffer.
// Returns the number of bytes written. Use WireSize to size the buffer.
func (l *Layer) SerializeInto(buf []byte) (int, error) {
	l = l.current()
	offset := 0
	if l.layout != nil && l.values == nil {
		for i, f := range l.fields {
			if ni := l.layout.numIdx[i]; ni >= 0 {
				n, err := packNumeric(f, buf[offset:], l.layout.numKinds[ni], l.nums[ni])
				if err != nil {
					return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
				}
				offset += n
				continue
			}
			n, err := packFieldInto(f, buf[offset:], l.objs[l.layout.objIdx[i]])
			if err != nil {
				return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
			}
			offset += n
		}
		return offset, nil
	}
	for i, f := range l.fields {
		if cf, ok := f.(*fields.ConditionalField); ok {
			if !cf.Active(l.values) {
				continue
			}
		}
		if l.layout != nil {
			if l.values != nil {
				if val, exists := l.values[f.Name()]; exists {
					n, err := packFieldInto(f, buf[offset:], val)
					if err != nil {
						return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
					}
					offset += n
					continue
				}
			}
			if ni := l.layout.numIdx[i]; ni >= 0 {
				n, err := packNumeric(f, buf[offset:], l.layout.numKinds[ni], l.nums[ni])
				if err != nil {
					return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
				}
				offset += n
				continue
			}
			n, err := packFieldInto(f, buf[offset:], l.objs[l.layout.objIdx[i]])
			if err != nil {
				return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
			}
			offset += n
			continue
		}
		val, exists := l.values[f.Name()]
		if !exists {
			continue
		}
		n, err := packFieldInto(f, buf[offset:], val)
		if err != nil {
			return offset, fmt.Errorf("packet: layer %s field %s: %w", l.proto, f.Name(), err)
		}
		offset += n
	}
	return offset, nil
}

func packFieldInto(f fields.Field, buf []byte, val any) (int, error) {
	switch a := val.(type) {
	case *decodedAddress:
		if size := addressSize(f); size != 0 && a.size == size {
			if size > len(buf) {
				return 0, io.ErrShortBuffer
			}
			return copy(buf, a.data[:size]), nil
		}
		val = a.load()
	case *decodedBytes:
		val = a.data
	}
	if pi, ok := f.(interface {
		PackInto([]byte, any) (int, error)
	}); ok {
		n, err := pi.PackInto(buf, val)
		if err != nil {
			return n, err
		}
		if n < 0 || n > len(buf) {
			return n, io.ErrShortBuffer
		}
		return n, nil
	}
	b, err := f.Pack(val)
	if err != nil {
		return 0, err
	}
	if len(b) > len(buf) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, b), nil
}

// WireSize computes the serialized size of this layer without allocating.
func (l *Layer) WireSize() int {
	l = l.current()
	if l.layout != nil {
		total := l.layout.fixedSize
		for _, i := range l.layout.varFields {
			val, exists := l.compactValueAt(i)
			if !exists {
				continue
			}
			switch v := val.(type) {
			case string:
				total += len(v)
			case []byte:
				total += len(v)
			default:
				f := l.fields[i]
				if s, ok := f.(interface{ PackedSize(any) int }); ok {
					total += s.PackedSize(val)
					continue
				}
				b, _ := f.Pack(val)
				total += len(b)
			}
		}
		return total
	}
	total := 0
	for _, f := range l.fields {
		if cf, ok := f.(*fields.ConditionalField); ok {
			if !cf.Active(l.values) {
				continue
			}
		}
		fixed := f.FixedSize()
		if fixed > 0 {
			total += fixed
			continue
		}
		// Variable-length field: must compute from value.
		val, exists := l.values[f.Name()]
		if !exists {
			continue
		}
		switch v := val.(type) {
		case string:
			total += len(v)
		case []byte:
			total += len(v)
		default:
			// Structured fields can report their encoded size without packing.
			if s, ok := f.(interface{ PackedSize(any) int }); ok {
				total += s.PackedSize(val)
				continue
			}
			b, _ := f.Pack(val)
			total += len(b)
		}
	}
	return total
}
