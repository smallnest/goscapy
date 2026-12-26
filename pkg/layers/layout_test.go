package layers

import (
	"sync"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestLayerDefinitionIsolation(t *testing.T) {
	for _, newLayer := range []packet.LayerFactory{NewEthernet, NewIP, NewIPv6, NewTCP, NewUDP, NewICMP, NewRaw} {
		t.Run(newLayer().Proto(), func(t *testing.T) {
			a, b := newLayer(), newLayer()
			original := b.Fields()[0]
			name := original.Name()
			f := a.FindField(name)
			if f == original || a.Fields()[0] != f {
				t.Fatal("field identity across instances")
			}
			f.(interface{ SetLengthOf(string) }).SetLengthOf("edited")
			if original.(interface{ LengthOf() string }).LengthOf() == "edited" {
				t.Fatal("shared mutable descriptor")
			}
			cp := a.Copy()
			a.Fields()[0] = fields.NewByteField("local", 1)
			if cp.FindField("local") == nil || b.FindField("local") != nil || newLayer().FindField("local") != nil {
				t.Fatal("definition sharing after Copy")
			}
			if err := a.Set("local", uint8(7)); err != nil {
				t.Fatal(err)
			}
			if _, err := cp.Get("local"); err == nil {
				t.Fatal("shared values after Copy")
			}
		})
	}
}

func TestConcurrentLayerDefinitionAccess(t *testing.T) {
	l := NewIP()
	if err := l.Set("ttl", uint8(33)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	got := make([]fields.Field, 32)
	for i := range got {
		wg.Go(func() {
			<-start
			if i%2 == 0 {
				got[i] = l.FindField("ttl")
			} else {
				got[i] = l.Fields()[5]
			}
			if v, err := l.Get("ttl"); err != nil || v != uint8(33) {
				t.Errorf("ttl %v, %v", v, err)
			}
		})
	}
	close(start)
	wg.Wait()
	for _, f := range got {
		if f == nil || f != got[0] {
			t.Fatal("inconsistent field instance")
		}
	}
}

func TestCompactLayerCopyValues(t *testing.T) {
	tcp := NewTCPWith(123, 456, TCPAck)
	cp := tcp.Copy()
	if err := tcp.Set("sport", uint16(888)); err != nil {
		t.Fatal(err)
	}
	if v, _ := cp.Get("sport"); v != uint16(123) {
		t.Fatal(v)
	}
	if cp.FindField("sport") != tcp.FindField("sport") {
		t.Fatal("lost shared definition")
	}
}
