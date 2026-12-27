package packet

import "reflect"

// DeepCopy returns an independent packet with cloned layers and mutable field
// values. The custom registry and field definitions are shared with the
// source, matching Copy; mutate field definitions only when both layers should
// observe the change.
func (p *Packet) DeepCopy() *Packet {
	if p == nil {
		return nil
	}
	cp := &Packet{registry: p.registry, layers: make([]*Layer, len(p.layers))}
	for i, layer := range p.layers {
		cp.layers[i] = layer.DeepCopy()
	}
	return cp
}

// DeepCopy returns a copy of the layer whose slice, map, pointer and exported
// struct field values are independent from the source. Field definitions are
// shared with the source, matching Copy. Paths through unexported struct fields
// remain shared because Go reflection cannot safely replace them.
func (l *Layer) DeepCopy() *Layer {
	if l == nil {
		return nil
	}
	source := l.expose()
	values := make(map[string]any, len(source.values))
	seen := make(map[copyVisit]reflect.Value)
	for name, value := range source.values {
		values[name] = deepCopyValue(value, seen)
	}
	return &Layer{proto: source.proto, fields: source.fields, values: values}
}

type copyVisit struct {
	typ reflect.Type
	ptr uintptr
	len int
}

func deepCopyValue(value any, seen map[copyVisit]reflect.Value) any {
	if value == nil {
		return nil
	}
	copied := deepCopyReflect(reflect.ValueOf(value), seen)
	if !copied.IsValid() {
		return nil
	}
	return copied.Interface()
}

func deepCopyReflect(value reflect.Value, seen map[copyVisit]reflect.Value) reflect.Value {
	if !value.IsValid() {
		return value
	}

	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		out := reflect.New(value.Type()).Elem()
		out.Set(deepCopyReflect(value.Elem(), seen))
		return out
	case reflect.Pointer:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		visit := copyVisit{typ: value.Type(), ptr: value.Pointer()}
		if copied, ok := seen[visit]; ok {
			return copied
		}
		out := reflect.New(value.Type().Elem())
		seen[visit] = out
		out.Elem().Set(deepCopyReflect(value.Elem(), seen))
		return out
	case reflect.Slice:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		if value.Type().Elem().Kind() == reflect.Uint8 {
			out := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
			reflect.Copy(out, value)
			return out
		}
		visit := copyVisit{typ: value.Type(), ptr: value.Pointer(), len: value.Len()}
		if copied, ok := seen[visit]; ok {
			return copied
		}
		out := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		seen[visit] = out
		for i := 0; i < value.Len(); i++ {
			out.Index(i).Set(deepCopyReflect(value.Index(i), seen))
		}
		return out
	case reflect.Array:
		out := reflect.New(value.Type()).Elem()
		for i := 0; i < value.Len(); i++ {
			out.Index(i).Set(deepCopyReflect(value.Index(i), seen))
		}
		return out
	case reflect.Map:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		visit := copyVisit{typ: value.Type(), ptr: value.Pointer()}
		if copied, ok := seen[visit]; ok {
			return copied
		}
		out := reflect.MakeMapWithSize(value.Type(), value.Len())
		seen[visit] = out
		iter := value.MapRange()
		for iter.Next() {
			key := deepCopyReflect(iter.Key(), seen)
			val := deepCopyReflect(iter.Value(), seen)
			out.SetMapIndex(key, val)
		}
		return out
	case reflect.Struct:
		out := reflect.New(value.Type()).Elem()
		out.Set(value)
		typ := value.Type()
		for i := 0; i < value.NumField(); i++ {
			if typ.Field(i).PkgPath != "" {
				continue
			}
			out.Field(i).Set(deepCopyReflect(value.Field(i), seen))
		}
		return out
	default:
		return value
	}
}
