package packet

import (
	"sync/atomic"

	"github.com/smallnest/goscapy/pkg/fields"
)

// NewLayerFactory prepares a constructor for layers with a stable field layout.
// define must return fresh, equivalent definitions on every call. Field methods
// must be safe for concurrent use and defaults must be immutable. Conditional
// fields and duplicate names automatically use NewLayer's dynamic storage.
func NewLayerFactory(proto string, define func() []fields.Field) LayerFactory {
	defs := define()
	layout := &layout{
		proto:  proto,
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
	return func() *Layer {
		c := newCompactLayer(layout, defaultNums, defaultObjs)
		c.Layer = Layer{proto: proto, fields: defs, compact: c}
		return &c.Layer
	}
}

func newCompactLayer(layout *layout, defaultNums []uint64, defaultObjs []any) *compactLayer {
	nc, oc := len(defaultNums), len(defaultObjs)
	var c *compactLayer
	switch {
	case nc == 0 && oc <= 1:
		h := new(struct {
			compactLayer
			objs [1]any
		})
		c = &h.compactLayer
		c.objs = h.objs[:oc]
	case nc <= 1 && oc <= 2:
		h := new(struct {
			compactLayer
			nums [1]uint64
			objs [2]any
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
		c.objs = h.objs[:oc]
	case nc <= 4 && oc == 0:
		h := new(struct {
			compactLayer
			nums [4]uint64
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
	case nc <= 4 && oc <= 2:
		h := new(struct {
			compactLayer
			nums [4]uint64
			objs [2]any
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
		c.objs = h.objs[:oc]
	case nc <= 5 && oc == 0:
		h := new(struct {
			compactLayer
			nums [5]uint64
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
	case nc <= 8 && oc == 0:
		h := new(struct {
			compactLayer
			nums [8]uint64
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
	case nc <= 8 && oc <= 2:
		h := new(struct {
			compactLayer
			nums [8]uint64
			objs [2]any
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
		c.objs = h.objs[:oc]
	case nc <= 10 && oc == 0:
		h := new(struct {
			compactLayer
			nums [10]uint64
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
	case nc <= 10 && oc <= 1:
		h := new(struct {
			compactLayer
			nums [10]uint64
			objs [1]any
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
		c.objs = h.objs[:oc]
	case nc <= 10 && oc <= 2:
		h := new(struct {
			compactLayer
			nums [10]uint64
			objs [2]any
		})
		c = &h.compactLayer
		c.nums = h.nums[:nc]
		c.objs = h.objs[:oc]
	default:
		c = &compactLayer{
			nums: make([]uint64, nc),
			objs: make([]any, oc),
		}
	}
	c.layout = layout
	copy(c.nums, defaultNums)
	copy(c.objs, defaultObjs)
	return c
}

type layout struct {
	proto        string
	fixedSize    int
	varFields    []int
	addressSizes []int
	numIdx       []int
	objIdx       []int
	numKinds     []numKind
	define       func() []fields.Field
	index        map[string]int
	spec         atomic.Pointer[protoSpec]
}

type compactLayer struct {
	Layer
	*layout
	nums    []uint64
	objs    []any
	private atomic.Pointer[Layer]
}

// Definitions are mutable through Fields and FindField. Publish an ordinary
// layer on first access so edits never reach the shared layout. Concurrent
// readers may race to publish, but all receive the same definitions.
func (l *Layer) expose() *Layer {
	c := l.compact
	if c == nil {
		return l
	}
	if p := c.private.Load(); p != nil {
		return p
	}
	p := &Layer{proto: l.proto, fields: c.define(), values: c.snapshot()}
	if c.private.CompareAndSwap(nil, p) {
		return p
	}
	return c.private.Load()
}

func (c *compactLayer) snapshot() map[string]any {
	m := make(map[string]any, len(c.index))
	for name, i := range c.index {
		if c.values != nil {
			if value, ok := c.values[name]; ok {
				m[name] = value
				continue
			}
		}
		if ni := c.numIdx[i]; ni >= 0 {
			m[name] = numberValue(c.numKinds[ni], c.nums[ni])
			continue
		}
		m[name] = addressValue(c.objs[c.objIdx[i]])
	}
	return m
}

func (l *Layer) current() *Layer {
	if l.compact != nil {
		if p := l.compact.private.Load(); p != nil {
			return p
		}
	}
	return l
}

func (l *Layer) lookup(name string) (any, bool) {
	l = l.current()
	if c := l.compact; c != nil {
		i, ok := c.index[name]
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
	if c := l.compact; c != nil {
		i, ok := c.index[name]
		if !ok {
			return 0, false
		}
		if c.values == nil {
			if ni := c.numIdx[i]; ni >= 0 {
				return c.nums[ni], true
			}
		} else if _, overridden := c.values[name]; !overridden {
			if ni := c.numIdx[i]; ni >= 0 {
				return c.nums[ni], true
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
	c := l.compact
	if c == nil {
		return l.values[l.fields[i].Name()], true
	}
	if c.values != nil {
		if value, ok := c.values[l.fields[i].Name()]; ok {
			return value, true
		}
	}
	if ni := c.numIdx[i]; ni >= 0 {
		return numberValue(c.numKinds[ni], c.nums[ni]), true
	}
	if oi := c.objIdx[i]; oi >= 0 {
		return addressValue(c.objs[oi]), true
	}
	return nil, false
}

func (l *Layer) setCompactField(i int, value any) {
	c := l.compact
	if ni := c.numIdx[i]; ni >= 0 {
		if bits, ok := numericBits(c.numKinds[ni], value); ok {
			c.nums[ni] = bits
			if c.values != nil {
				delete(c.values, l.fields[i].Name())
			}
			return
		}
		if c.values == nil {
			c.values = make(map[string]any, 1)
		}
		c.values[l.fields[i].Name()] = value
		return
	}
	c.objs[c.objIdx[i]] = value
}

// writable releases stale payload references after exposure. Only a writer
// can clear the slots, since readers may still be finishing a compact read.
func (l *Layer) writable() *Layer {
	p := l.current()
	if p != l && l.compact != nil {
		clear(l.compact.objs)
		l.compact.objs = nil
		l.compact.nums = nil
		l.compact.values = nil
	}
	return p
}
