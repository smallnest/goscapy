package packet_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/smallnest/goscapy/pkg/fields"
	"github.com/smallnest/goscapy/pkg/packet"
)

func TestRegistryIsolation(t *testing.T) {
	r := packet.NewRegistry()
	for _, proto := range []string{"Outer", "A", "B"} {
		r.RegisterLayer(proto, packet.NewLayerFactory(proto, func() []fields.Field { return []fields.Field{fields.NewByteField("id", 0)} }))
	}
	r.RegisterHeuristic("Outer", "id", uint8(1), "A")
	r.RegisterBinding("A", "Outer", "id", uint8(1))
	r.RegisterBinding("B", "Outer", "id", uint8(2))
	r.Freeze()
	other := r.Clone()
	other.RegisterNextLayer("Outer", 1, "B")
	other.RegisterNextLayer("Outer", 2, "B")
	other.RegisterBinding("A", "Outer", "id", uint8(9))
	other.RegisterBuildHooks("B", packet.BuildHooks{Finalize: func(_ *packet.Packet, _ int, _, header []byte) error { header[0] = 42; return nil }})
	other.Freeze()
	if slices.Contains(packet.ListLayers(), "Outer") || !slices.Equal(r.FieldNames("Outer"), []string{"id"}) {
		t.Fatal("registry isolation failed")
	}
	var wg sync.WaitGroup
	for _, tc := range []struct {
		reg   *packet.Registry
		proto string
		wire  []byte
	}{{r, "A", []byte{1, 3}}, {other, "B", []byte{2, 42}}} {
		wg.Go(func() {
			for range 100 {
				pkt, err := tc.reg.DissectByProto([]byte{1, 3}, "Outer")
				if err != nil || pkt.Last().Proto() != tc.proto {
					t.Errorf("decoded %v, %v", pkt, err)
					return
				}
				got, err := pkt.Copy().Build()
				if err != nil || !bytes.Equal(got, tc.wire) || !strings.Contains(pkt.Show2(), "###[ "+tc.proto+" ]###") {
					t.Errorf("wire=%x err=%v show=%s", got, err, pkt.Show2())
					return
				}
			}
		})
	}
	wg.Wait()
	defer func() {
		if recover() == nil {
			t.Error("frozen registry accepted a registration")
		}
	}()
	r.RegisterKeyField("Outer", "changed")
}

func TestRegistryBuildStages(t *testing.T) {
	r := packet.NewRegistry()
	p := r.NewFrom(packet.NewLayer("Body", []fields.Field{fields.NewStrField("data", "")}))
	hooks := packet.BuildHooks{Prepare: func(l *packet.Layer) error { return l.Set("data", "abc") }}
	r.RegisterBuildHooks("Body", hooks)
	if b, err := p.Build(); err != nil || string(b) != "abc" {
		t.Fatal(b, err)
	}
	sentinel := errors.New("stage failure")
	hooks.Finalize = func(*packet.Packet, int, []byte, []byte) error { return sentinel }
	r.RegisterBuildHooks("Body", hooks)
	if _, err := p.Build(); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	hooks.Prepare = func(*packet.Layer) error { return sentinel }
	hooks.Finalize = nil
	r.RegisterBuildHooks("Body", hooks)
	if _, err := p.Build(); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
}

func TestRegistryOverAppliesBindings(t *testing.T) {
	registry := packet.NewRegistry()
	registry.RegisterBinding("Inner", "Outer", "id", uint8(7))
	registry.RegisterBuildHooks("Inner", packet.BuildHooks{
		Finalize: func(_ *packet.Packet, _ int, _, header []byte) error {
			header[0] = 99
			return nil
		},
	})
	lower := packet.NewLayer("Outer", []fields.Field{fields.NewByteField("id", 0)})
	upper := packet.NewLayer("Inner", []fields.Field{fields.NewByteField("id", 0)})

	pkt := registry.Over(lower, upper)
	got, err := pkt.Build()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{7, 99}) {
		t.Fatalf("built %x, want 0763", got)
	}
	if pkt.Registry() != registry {
		t.Fatal("packet did not retain its registry")
	}
	var nilPacket *packet.Packet
	if nilPacket.Registry() != nil {
		t.Fatal("nil packet returned a registry")
	}
}
