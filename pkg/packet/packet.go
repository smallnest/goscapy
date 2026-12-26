package packet

import (
	"fmt"
	"strings"

	"github.com/smallnest/goscapy/pkg/fields"
)

// Packet is a stack of protocol layers forming a complete network packet.
// Layers are ordered from lowest (e.g. Ethernet) to highest (e.g. TCP + payload).
type Packet struct {
	layers []*Layer
}

// New creates an empty packet.
func New() *Packet {
	return &Packet{}
}

// NewFrom creates a packet initialized with the given layers.
func NewFrom(layers ...*Layer) *Packet {
	return &Packet{layers: layers}
}

// Layers returns the packet's layers.
func (p *Packet) Layers() []*Layer { return p.layers }

// Push adds a layer on top of the packet (after the current highest layer).
// Returns the packet for chaining.
func (p *Packet) Push(layer *Layer) *Packet {
	p.layers = append(p.layers, layer)
	return p
}

// Insert adds a layer below all current layers (becomes the new lowest layer).
// Returns the packet for chaining.
func (p *Packet) Insert(layer *Layer) *Packet {
	p.layers = append([]*Layer{layer}, p.layers...)
	return p
}

// InsertAfter inserts a layer immediately after the first layer matching the
// given protocol name. If no matching layer is found, the layer is pushed on top.
// Returns the packet for chaining.
//
// Example: packet [Ethernet, IPv6, TCP] → InsertAfter("IPv6", hopByHop)
//
//	→ [Ethernet, IPv6, hopByHop, TCP]
func (p *Packet) InsertAfter(proto string, layer *Layer) *Packet {
	for i, l := range p.layers {
		if l.Proto() == proto {
			p.layers = append(p.layers[:i+1], append([]*Layer{layer}, p.layers[i+1:]...)...)
			return p
		}
	}
	// Not found, push on top.
	p.layers = append(p.layers, layer)
	return p
}

// GetLayer returns the first layer matching the protocol name, or nil.
func (p *Packet) GetLayer(proto string) *Layer {
	for _, l := range p.layers {
		if l.Proto() == proto {
			return l
		}
	}
	return nil
}

// GetLayers returns all layers matching the protocol name, in stack order.
// This is useful for tunneled packets (e.g. VXLAN) where the same protocol
// may appear both in the outer encapsulation and inner payload.
//
// Example: a VXLAN packet has [Ethernet, IP, UDP, VXLAN, Ethernet, IP, UDP, Payload].
// GetLayers("IP") returns [outer IP, inner IP].
// GetLayers("UDP") returns [outer UDP, inner UDP].
func (p *Packet) GetLayers(proto string) []*Layer {
	result := make([]*Layer, 0, len(p.layers))
	for _, l := range p.layers {
		if l.Proto() == proto {
			result = append(result, l)
		}
	}
	return result
}

// GetNthLayer returns the n-th (0-indexed) layer matching the protocol name, or nil.
// GetNthLayer("IP", 0) is equivalent to GetLayer("IP").
func (p *Packet) GetNthLayer(proto string, n int) *Layer {
	count := 0
	for _, l := range p.layers {
		if l.Proto() == proto {
			if count == n {
				return l
			}
			count++
		}
	}
	return nil
}

// HasLayer reports whether the packet contains a layer with the given protocol name.
func (p *Packet) HasLayer(proto string) bool {
	return p.GetLayer(proto) != nil
}

// First returns the lowest layer (usually the link layer).
func (p *Packet) First() *Layer {
	if len(p.layers) == 0 {
		return nil
	}
	return p.layers[0]
}

// Last returns the highest layer.
func (p *Packet) Last() *Layer {
	if len(p.layers) == 0 {
		return nil
	}
	return p.layers[len(p.layers)-1]
}

// Len returns the number of layers.
func (p *Packet) Len() int { return len(p.layers) }

// String returns a summary of the packet's layer stack.
func (p *Packet) String() string {
	if len(p.layers) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(p.layers) * 8) // approximate: " / " + proto name
	b.WriteString(p.layers[0].Proto())
	for _, l := range p.layers[1:] {
		b.WriteString(" / ")
		b.WriteString(l.Proto())
	}
	return b.String()
}

// Copy returns a shallow copy of the packet (shares layer objects).
func (p *Packet) Copy() *Packet {
	cp := &Packet{layers: make([]*Layer, len(p.layers))}
	copy(cp.layers, p.layers)
	return cp
}

// Sync re-applies all binding rules between consecutive layer pairs.
// Call this after modifying field values on a layer that is part of a packet
// to keep lower-layer protocol type fields consistent.
func (p *Packet) Sync() {
	for i := range len(p.layers) - 1 {
		applyBindings(p.layers[i], p.layers[i+1])
	}
}

// Validate checks that all layers have consistent field values.
func (p *Packet) Validate() error {
	for i, l := range p.layers {
		l = l.current()
		for _, f := range l.fields {
			if cf, ok := f.(*fields.ConditionalField); ok {
				if cf.Active(l.values) {
					if _, exists := l.values[f.Name()]; !exists {
						return fmt.Errorf("packet: layer %d (%s) conditional field %q is active but has no value", i, l.Proto(), f.Name())
					}
				}
			}
		}
	}
	return nil
}

// Build serializes the entire packet into wire-format bytes.
// It applies binding rules (Sync), then serializes all layers bottom-to-top,
// calling registered BuildHooks for derived field computation (checksums, lengths).
func (p *Packet) Build() ([]byte, error) {
	return p.BuildFrom(0)
}

// BuildFrom serializes the packet starting from the given layer index.
// BuildFrom(0) is equivalent to Build().
// BuildFrom(1) skips the lowest layer (e.g., build from IP onward, no Ethernet).
func (p *Packet) BuildFrom(startIdx int) ([]byte, error) {
	return p.buildFrom(startIdx, nil, false)
}

// BuildInto serializes the packet into the provided buffer.
// Returns the slice buf[0:n] containing the serialized bytes.
// The buffer must have sufficient capacity; use Build to let the packet allocate.
func (p *Packet) BuildInto(buf []byte) ([]byte, error) {
	return p.BuildFromInto(0, buf)
}

// BuildFromInto serializes the packet starting from the given layer index into buf.
func (p *Packet) BuildFromInto(startIdx int, buf []byte) ([]byte, error) {
	return p.buildFrom(startIdx, buf, true)
}

// buildFrom is the shared implementation for BuildFrom and BuildFromInto.
// When reuseBuf is false, it allocates a right-sized buffer.
func (p *Packet) buildFrom(startIdx int, buf []byte, reuseBuf bool) ([]byte, error) {
	if startIdx < 0 || startIdx >= len(p.layers) {
		return nil, fmt.Errorf("packet: build index %d out of range [0, %d)", startIdx, len(p.layers))
	}

	p.Sync()
	n := len(p.layers)

	// Phase 1: Compute layer offsets and total wire size.
	var inlineOffsets [8]int
	var layerOff []int
	if n < len(inlineOffsets) {
		layerOff = inlineOffsets[:n+1]
	} else {
		layerOff = make([]int, n+1)
	}
	total := 0
	for i := startIdx; i < n; i++ {
		layerOff[i] = total
		total += p.layers[i].WireSize()
	}
	layerOff[n] = total

	if reuseBuf {
		if cap(buf) < total {
			return nil, fmt.Errorf("packet: buffer capacity %d is smaller than required %d", cap(buf), total)
		}
		buf = buf[:total]
	} else {
		buf = make([]byte, total)
	}

	// Phase 2: Serialize non-hooked layers bottom-to-top so upper bytes are available.
	for i := startIdx; i < n; i++ {
		if lookupBuildHook(p.layers[i].Proto()) == nil {
			_, err := p.layers[i].SerializeInto(buf[layerOff[i]:layerOff[i+1]])
			if err != nil {
				return nil, err
			}
		}
	}

	// Phase 3: Run build hooks bottom-to-top, writing into reserved space.
	for i := startIdx; i < n; i++ {
		hook := lookupBuildHook(p.layers[i].Proto())
		if hook == nil {
			continue
		}
		layerSize := layerOff[i+1] - layerOff[i]
		upper := buf[layerOff[i+1]:total]
		written, err := hook(p, i, upper, buf[layerOff[i]:layerOff[i+1]])
		if err != nil {
			return nil, fmt.Errorf("packet: build hook for %s: %w", p.layers[i].Proto(), err)
		}
		if written != layerSize {
			return nil, fmt.Errorf("packet: build hook for %s wrote %d bytes, expected %d", p.layers[i].Proto(), written, layerSize)
		}
	}

	return buf, nil
}
