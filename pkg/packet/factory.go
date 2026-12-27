package packet

import (
	"github.com/smallnest/goscapy/pkg/fields"
)

const (
	compactNums = 8
	compactObjs = 2
)

// NewLayerFactory prepares a constructor for layers with a stable field layout.
// define must return fresh, equivalent definitions on every call. Field methods
// must be safe for concurrent use and defaults must be immutable. Conditional
// fields, duplicate names, and layouts too large for inline storage
// automatically use NewLayer's dynamic storage.
func NewLayerFactory(proto string, define func() []fields.Field) LayerFactory {
	defs := define()
	layout := &layout{
		proto:  proto,
		defs:   defs,
		define: define,
		index:  make(map[string]int, len(defs)),
		numIdx: make([]int, len(defs)),
		objIdx: make([]int, len(defs)),
	}
	for i := range layout.numIdx {
		layout.numIdx[i] = -1
		layout.objIdx[i] = -1
	}
	var defaultNums []uint64
	var defaultObjs []any
	for i, f := range defs {
		_, conditional := f.(*fields.ConditionalField)
		if _, duplicate := layout.index[f.Name()]; conditional || duplicate {
			return func() *Layer { return NewLayer(proto, define()) }
		}
		layout.index[f.Name()] = i
		if fixed := f.FixedSize(); fixed > 0 {
			layout.fixedSize += fixed
		} else {
			layout.varFields = append(layout.varFields, i)
		}
		if n := addressSize(f); n != 0 {
			if layout.addressSizes == nil {
				layout.addressSizes = make([]int, len(defs))
			}
			layout.addressSizes[i] = n
		}
		if kind := numericKind(f); kind != numNone {
			if bits, ok := numericBits(kind, f.DefaultVal()); ok {
				layout.numIdx[i] = len(defaultNums)
				layout.numKinds = append(layout.numKinds, kind)
				defaultNums = append(defaultNums, bits)
				continue
			}
		}
		layout.objIdx[i] = len(defaultObjs)
		defaultObjs = append(defaultObjs, f.DefaultVal())
	}
	if len(defaultNums) > compactNums || len(defaultObjs) > compactObjs {
		return func() *Layer { return NewLayer(proto, define()) }
	}
	layout.defaultNums = defaultNums
	layout.defaultObjs = defaultObjs
	return func() *Layer {
		layer := new(Layer)
		layer.initCompact(layout)
		return layer
	}
}

func (l *Layer) initCompact(layout *layout) {
	l.proto = layout.proto
	l.fields = layout.defs
	l.layout = layout
	copy(l.nums[:], layout.defaultNums)
	copy(l.objs[:], layout.defaultObjs)
}

type layout struct {
	proto        string
	defs         []fields.Field
	fixedSize    int
	varFields    []int
	addressSizes []int
	numIdx       []int
	objIdx       []int
	numKinds     []numKind
	defaultNums  []uint64
	defaultObjs  []any
	define       func() []fields.Field
	index        map[string]int
}

// Definitions are mutable through Fields and FindField. Publish an ordinary
// layer on first access so edits never reach the shared layout. Concurrent
// readers may race to publish, but all receive the same definitions.
func (l *Layer) expose() *Layer {
	if l.layout == nil {
		return l
	}
	if p := l.exposed.Load(); p != nil {
		return p
	}
	p := &Layer{proto: l.proto, fields: l.layout.define(), values: l.snapshot()}
	if l.exposed.CompareAndSwap(nil, p) {
		return p
	}
	return l.exposed.Load()
}

func (l *Layer) snapshot() map[string]any {
	m := make(map[string]any, len(l.layout.index))
	for name, i := range l.layout.index {
		if value, ok := l.values[name]; ok {
			m[name] = value
			continue
		}
		if ni := l.layout.numIdx[i]; ni >= 0 {
			m[name] = numberValue(l.layout.numKinds[ni], l.nums[ni])
			continue
		}
		m[name] = objectValue(l.objs[l.layout.objIdx[i]])
	}
	return m
}

func (l *Layer) current() *Layer {
	if l.layout != nil {
		if p := l.exposed.Load(); p != nil {
			return p
		}
	}
	return l
}

func (l *Layer) lookup(name string) (any, bool) {
	l = l.current()
	if l.layout != nil {
		i, ok := l.layout.index[name]
		if !ok {
			return nil, false
		}
		return l.compactValueAt(i)
	}
	v, ok := l.values[name]
	return v, ok
}

func (l *Layer) lookupUint(name string) (uint64, bool) {
	l = l.current()
	if l.layout != nil {
		i, ok := l.layout.index[name]
		if !ok {
			return 0, false
		}
		if l.values == nil {
			if ni := l.layout.numIdx[i]; ni >= 0 {
				return l.nums[ni], true
			}
		} else if _, overridden := l.values[name]; !overridden {
			if ni := l.layout.numIdx[i]; ni >= 0 {
				return l.nums[ni], true
			}
		}
		v, ok := l.compactValueAt(i)
		if !ok {
			return 0, false
		}
		return toUint64(v), true
	}
	v, ok := l.values[name]
	if !ok {
		return 0, false
	}
	return toUint64(v), true
}

func (l *Layer) compactValueAt(i int) (any, bool) {
	if l.layout == nil {
		return l.values[l.fields[i].Name()], true
	}
	if value, ok := l.values[l.fields[i].Name()]; ok {
		return value, true
	}
	if ni := l.layout.numIdx[i]; ni >= 0 {
		return numberValue(l.layout.numKinds[ni], l.nums[ni]), true
	}
	if oi := l.layout.objIdx[i]; oi >= 0 {
		return objectValue(l.objs[oi]), true
	}
	return nil, false
}

func (l *Layer) setCompactField(i int, value any) {
	if ni := l.layout.numIdx[i]; ni >= 0 {
		if bits, ok := numericBits(l.layout.numKinds[ni], value); ok {
			l.nums[ni] = bits
			if l.values != nil {
				delete(l.values, l.fields[i].Name())
			}
			return
		}
		if l.values == nil {
			l.values = make(map[string]any, 1)
		}
		l.values[l.fields[i].Name()] = value
		return
	}
	l.objs[l.layout.objIdx[i]] = value
}

// writable releases stale payload references after exposure. Only a writer
// can clear the slots, since readers may still be finishing a compact read.
func (l *Layer) writable() *Layer {
	p := l.current()
	if p != l && l.layout != nil {
		clear(l.objs[:])
		l.values = nil
	}
	return p
}
