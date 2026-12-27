package packet

import (
	"fmt"

	"github.com/smallnest/goscapy/pkg/fields"
)

// LayerFactory creates a new empty Layer for the given protocol name.
type LayerFactory func() *Layer

// HeaderSizeFunc returns the actual header size in bytes for a layer,
// given the values already parsed from the wire.
type HeaderSizeFunc func(layer *Layer) int

// DissectorFunc identifies a protocol from raw bytes and returns the protocol
// name. It may also return a skip count for protocols that consume a known
// prefix (e.g., Ethernet always consumes 14 bytes before upper-layer parsing).
type DissectorFunc func(data []byte) (proto string, skip int, err error)

// maxTunnelDepth limits recursive tunnel dissection to prevent stack overflow.
const maxTunnelDepth = 8

const inlineDissectLayers = 4

type dissectStack struct {
	Packet
	layerPtrs [inlineDissectLayers]*Layer
	layers    [inlineDissectLayers]Layer
	addresses [4]decodedAddress
	rawData   decodedBytes
}

// PostParseHook is called after a layer's fixed fields are parsed and the
// actual header size is determined. It receives the "extra" bytes between
// the fixed fields and the full header boundary (e.g., TCP/IP options).
// The hook can parse these bytes and store results in the layer via Set.
type PostParseHook func(layer *Layer, extra []byte) error

// NextLayerFunc determines the next upper-layer protocol by inspecting the
// parsed layer and the remaining (not-yet-consumed) payload bytes. It is used
// for protocols whose next layer is not encoded in a single key field —
// for example MPLS, where the inner protocol is guessed from the first nibble
// of the payload. Returning "" falls back to key-field / heuristic resolution.
type NextLayerFunc func(layer *Layer, remaining []byte) string

// Dissect parses raw bytes into a structured Packet.
//
// The first layer is identified by calling startFn. Subsequent layers are
// resolved based on the lower layer's key field value or registered heuristics.
//
// For backward compatibility, startFn receives the full raw byte slice and
// returns the protocol name.
func Dissect(raw []byte, startFn func([]byte) (string, error)) (*Packet, error) {
	return defaultRegistry.Dissect(raw, startFn)
}

// Dissect uses this registry for all layers, including nested tunnels.
func (r *Registry) Dissect(raw []byte, startFn func([]byte) (string, error)) (*Packet, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("packet: Dissect: empty input")
	}
	if startFn == nil {
		return nil, fmt.Errorf("packet: Dissect: startFn is nil")
	}

	firstProto, err := startFn(raw)
	if err != nil {
		return nil, fmt.Errorf("packet: Dissect: %w", err)
	}

	return r.dissect(raw, firstProto, 0)
}

// DissectByProto parses raw bytes starting from the named protocol. The
// protocol must have been registered via RegisterLayer.
func DissectByProto(raw []byte, firstProto string) (*Packet, error) {
	return defaultRegistry.DissectByProto(raw, firstProto)
}

// DissectByProto starts decoding at a named layer in this registry.
func (r *Registry) DissectByProto(raw []byte, firstProto string) (*Packet, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("packet: DissectByProto: empty input")
	}
	if spec := r.specs[firstProto]; spec == nil || spec.factory == nil {
		return nil, fmt.Errorf("packet: DissectByProto: unknown protocol %q", firstProto)
	}
	return r.dissect(raw, firstProto, 0)
}

// dissect is the internal recursive dissection engine. depth tracks tunnel
// nesting to prevent infinite recursion on malformed packets.
func (r *Registry) dissect(raw []byte, firstProto string, depth int) (*Packet, error) {
	if depth > maxTunnelDepth {
		return nil, fmt.Errorf("packet: Dissect: max tunnel depth %d exceeded", maxTunnelDepth)
	}

	// Keep the common four-layer stack in the packet allocation.
	stack := new(dissectStack)
	pkt := &stack.Packet
	pkt.registry = r
	pkt.layers = stack.layerPtrs[:0]
	addresses := addressBuffer(stack.addresses[:])
	remaining := raw
	currentProto := firstProto

	for currentProto != "" {
		spec := r.specs[currentProto]
		if spec == nil || spec.factory == nil {
			break
		}

		var layer *Layer
		if spec.layout != nil && len(pkt.layers) < len(stack.layers) {
			layer = &stack.layers[len(pkt.layers)]
			layer.initCompact(spec.layout)
		} else {
			layer = spec.factory()
		}
		if layer == nil {
			return nil, fmt.Errorf("packet: nil layer from %s factory", currentProto)
		}
		consumed, err := layer.parseFields(remaining, &addresses)
		if err != nil {
			// A port is only a hint. A partial application record is still
			// valid transport payload and must survive offline capture.
			if prev := pkt.Last(); prev != nil && (prev.Proto() == "TCP" || prev.Proto() == "UDP") {
				break
			}
			return nil, fmt.Errorf("packet: Dissect: layer %s: %w", currentProto, err)
		}

		actualHeaderSize := consumed
		if spec.headerSizeFn != nil {
			if hs := spec.headerSizeFn(layer); hs < consumed {
				return nil, fmt.Errorf("packet: Dissect: layer %s declares %d bytes, parsed %d", currentProto, hs, consumed)
			} else if hs > 0 {
				actualHeaderSize = hs
			}
		}

		if actualHeaderSize <= 0 {
			return nil, fmt.Errorf("packet: Dissect: layer %s consumed no bytes", currentProto)
		}
		if actualHeaderSize > len(remaining) {
			return nil, fmt.Errorf("packet: Dissect: layer %s: header size %d exceeds remaining bytes %d",
				currentProto, actualHeaderSize, len(remaining))
		}

		if spec.postParseHook != nil {
			if actualHeaderSize > consumed {
				if err := spec.postParseHook(layer, remaining[consumed:actualHeaderSize]); err != nil {
					return nil, fmt.Errorf("packet: Dissect: layer %s post-parse: %w", currentProto, err)
				}
			}
		}

		pkt.Push(layer)
		remaining = remaining[actualHeaderSize:]

		// Check if this is a tunnel protocol — if so, recursively dissect the payload.
		if spec.hasTunnel {
			if len(remaining) == 0 {
				break
			}
			innerPkt, err := r.dissect(remaining, spec.tunnelPayload, depth+1)
			if err != nil {
				return nil, fmt.Errorf("packet: Dissect: tunnel %s: %w", currentProto, err)
			}
			pkt.layers = append(pkt.layers, innerPkt.layers...)
			// The inner dissection consumed all remaining bytes (it appends its
			// own Raw layer for any trailer); clear remaining so the leftover
			// handling below does not append a second, duplicate Raw layer.
			remaining = nil
			break
		}

		if len(remaining) == 0 {
			break
		}

		// Resolve next layer via custom func, then key field or heuristics.
		if spec.nextLayerFn != nil {
			if next := spec.nextLayerFn(layer, remaining); next != "" {
				currentProto = next
				continue
			}
		}
		currentProto = resolveNextLayerSpec(spec, layer)
		if nextSpec := r.specs[currentProto]; nextSpec != nil && nextSpec.payloadMatcher != nil && !nextSpec.payloadMatcher(remaining) {
			break
		}
	}

	// Wrap leftover bytes as Raw payload.
	if len(remaining) > 0 {
		rawLayer := stack.makeRawLayer(r, len(pkt.layers), remaining)
		pkt.Push(rawLayer)
	}

	return pkt, nil
}

func resolveNextLayerSpec(spec *protoSpec, layer *Layer) string {
	if spec == nil {
		return ""
	}
	for _, rule := range spec.nextRules {
		if val, ok := layer.lookupUint(rule.field); ok {
			if next, found := rule.targets[val]; found {
				return next
			}
		}
	}
	return ""
}

// toUint64 converts common integer types to uint64 for map lookup.
func toUint64(v any) uint64 {
	switch val := v.(type) {
	case uint8:
		return uint64(val)
	case uint16:
		return uint64(val)
	case uint32:
		return uint64(val)
	case uint64:
		return val
	case int:
		return uint64(val)
	case int32:
		return uint64(val)
	case int64:
		return uint64(val)
	default:
		return 0
	}
}

// makeRawLayer creates a Raw layer with the given payload bytes.
func (s *dissectStack) makeRawLayer(r *Registry, layerIndex int, payload []byte) *Layer {
	if spec := r.specs["Raw"]; spec != nil && spec.factory != nil {
		var layer *Layer
		if spec.layout != nil && layerIndex < len(s.layers) {
			layer = &s.layers[layerIndex]
			layer.initCompact(spec.layout)
		} else {
			layer = spec.factory()
		}
		if layer != nil {
			if layer.layout != nil {
				if field, ok := layer.layout.index["load"]; ok && layer.layout.objIdx[field] >= 0 {
					s.rawData.data = payload
					layer.objs[layer.layout.objIdx[field]] = &s.rawData
					return layer
				}
			}
			_ = layer.Set("load", payload)
			return layer
		}
	}
	layer := NewLayer("Raw", []fields.Field{fields.NewStrField("load", "")})
	_ = layer.Set("load", payload)
	return layer
}
