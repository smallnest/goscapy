package packet

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
)

func TestLayerFactoryMatchesDynamic(t *testing.T) {
	for _, n := range []int{0, 1, 5, 6, 10, 11} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			define := func() []fields.Field {
				fs := make([]fields.Field, n)
				for i := range fs {
					fs[i] = fields.NewByteField(fmt.Sprint(i), uint8(i))
				}
				return fs
			}
			makeLayer := NewLayerFactory("test", define)
			l := makeLayer()
			d := NewLayer("test", define())
			for _, exposed := range []bool{false, true} {
				if exposed {
					l.Fields()
				}
				for _, layer := range []*Layer{l, d} {
					if got, err := layer.ParseFields(bytes.Repeat([]byte{42}, n)); err != nil || got != n {
						t.Fatal(got, err)
					}
					if n > 0 {
						if err := layer.SetField(n-1, uint8(5)); err != nil {
							t.Fatal(err)
						}
						if v, err := layer.GetField(n - 1); err != nil || v != uint8(5) {
							t.Fatal(v, err)
						}
						layer.Values()["0"] = nil
					}
					if err := layer.Set("missing", nil); err == nil {
						t.Fatal("accepted unknown field")
					}
				}
				a, err := l.SerializeFields()
				b, err2 := d.SerializeFields()
				if err != nil || err2 != nil || !bytes.Equal(a, b) || !reflect.DeepEqual(l.Values(), d.Values()) || !reflect.DeepEqual(l.JSON(), d.JSON()) || l.String() != d.String() {
					t.Fatalf("exposed=%v got %v want %v", exposed, l, d)
				}
			}
		})
	}
}

func TestLayerFactoryDynamicFallback(t *testing.T) {
	makeLayer := NewLayerFactory("conditional", func() []fields.Field {
		return []fields.Field{fields.NewByteField("flag", 0), fields.NewConditionalField(fields.NewByteField("x", 0), func(v map[string]any) bool { return v["flag"] == uint8(1) })}
	})
	l := makeLayer()
	if _, err := l.Get("x"); err == nil {
		t.Fatal("inactive default")
	}
	if n, err := l.ParseFields([]byte{1, 2}); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if v, _ := l.Get("x"); v != uint8(2) {
		t.Fatal(v)
	}
	duplicate := NewLayerFactory("dup", func() []fields.Field {
		return []fields.Field{fields.NewByteField("x", 1), fields.NewByteField("x", 2)}
	})()
	if v, _ := duplicate.GetField(0); v != uint8(2) {
		t.Fatal(v)
	}
}
