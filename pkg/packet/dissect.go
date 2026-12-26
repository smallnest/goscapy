package packet

import (
	"fmt"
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

type nextRule struct {
	field   string
	targets map[uint64]string
}

type protoSpec struct {
	proto          string
	nextRules      []nextRule
	bindings       map[string][]BindingRule
	headerSizeFn   HeaderSizeFunc
	payloadMatcher func([]byte) bool
	tunnelPayload  string
	hasTunnel      bool
	postParseHook  PostParseHook
	nextLayerFn    NextLayerFunc
}

type dissectReg struct {
	payloadMatchers map[string]func([]byte) bool
	factories       map[string]LayerFactory
	nextLayer       map[string][]nextRule     // in field registration order
	specs           map[string]*protoSpec     // per-protocol lookup avoiding repeated registry maps
	headerSizeFn    map[string]HeaderSizeFunc // proto → function to compute variable header size
	dissectors      map[string]DissectorFunc  // proto → function to identify this protocol from raw bytes
	tunnelPayload   map[string]string         // proto → inner proto for tunnel-encapsulated payloads
	postParseHooks  map[string]PostParseHook  // proto → hook called after fixed fields are parsed
	nextLayerFns    map[string]NextLayerFunc  // proto → function resolving next layer from payload
}

// dissectRegistry holds all protocol dissection registrations.
// Must be populated during init() only; read-only after program startup.
// Not safe for concurrent writes.
var dissectRegistry = dissectReg{
	payloadMatchers: make(map[string]func([]byte) bool),
	factories:       make(map[string]LayerFactory),
	nextLayer:       make(map[string][]nextRule),
	specs:           make(map[string]*protoSpec),
	headerSizeFn:    make(map[string]HeaderSizeFunc),
	dissectors:      make(map[string]DissectorFunc),
	tunnelPayload:   make(map[string]string),
	postParseHooks:  make(map[string]PostParseHook),
	nextLayerFns:    make(map[string]NextLayerFunc),
}

func specFor(proto string) *protoSpec {
	spec := dissectRegistry.specs[proto]
	if spec == nil {
		spec = &protoSpec{proto: proto}
		dissectRegistry.specs[proto] = spec
	}
	return spec
}

// RegisterLayer registers a layer factory for the given protocol name.
func RegisterLayer(proto string, factory LayerFactory) {
	spec := specFor(proto)
	dissectRegistry.factories[proto] = func() *Layer {
		layer := factory()
		if layer != nil && layer.compact != nil {
			layout := layer.compact.layout
			if layout.proto == proto {
				layout.spec.Store(spec)
			}
		}
		return layer
	}
}

// RegisterNextLayer registers a mapping from a key field value to the next
// upper-layer protocol name.
func RegisterNextLayer(proto string, keyValue uint64, nextProto string) {
	primaryRule(proto).targets[keyValue] = nextProto
}

// RegisterKeyField selects the primary field used by RegisterNextLayer.
func RegisterKeyField(proto, fieldName string) {
	primaryRule(proto).field = fieldName
}

// RegisterNextLayer may run before RegisterKeyField.
func primaryRule(proto string) *nextRule {
	spec := specFor(proto)
	if len(spec.nextRules) == 0 {
		spec.nextRules = []nextRule{{targets: make(map[uint64]string)}}
	}
	dissectRegistry.nextLayer[proto] = spec.nextRules
	return &spec.nextRules[0]
}

// RegisterHeaderSizeFunc registers a function that computes the actual wire
// header size for a protocol layer after its fields have been parsed.
func RegisterHeaderSizeFunc(proto string, fn HeaderSizeFunc) {
	specFor(proto).headerSizeFn = fn
	dissectRegistry.headerSizeFn[proto] = fn
}

// RegisterDissector registers a protocol identification function that can
// determine the starting protocol from raw bytes.
func RegisterDissector(proto string, fn DissectorFunc) {
	dissectRegistry.dissectors[proto] = fn
}

// RegisterPayloadMatcher validates inferred payloads before dissection.
// A failed match leaves the bytes as Raw. Explicit DissectByProto calls
// still parse the requested layer. Register matchers during init only.
func RegisterPayloadMatcher(proto string, match func([]byte) bool) {
	specFor(proto).payloadMatcher = match
	dissectRegistry.payloadMatchers[proto] = match
}

// RegisterHeuristic registers a heuristic rule: when lowerProto's field equals
// value, the next upper-layer protocol is nextProto. Fields are tried in
// registration order, so destination and source port rules can coexist.
//
// Example:
//
//	RegisterHeuristic("UDP", "dport", uint16(53), "DNS")
//	RegisterHeuristic("Ethernet", "type", uint16(0x86DD), "IPv6")
func RegisterHeuristic(lowerProto, field string, value any, nextProto string) {
	spec := specFor(lowerProto)
	primary := primaryRule(lowerProto)
	if primary.field == "" {
		primary.field = field
	}
	for i := range spec.nextRules {
		if spec.nextRules[i].field == field {
			spec.nextRules[i].targets[toUint64(value)] = nextProto
			dissectRegistry.nextLayer[lowerProto] = spec.nextRules
			return
		}
	}
	spec.nextRules = append(spec.nextRules, nextRule{field, map[uint64]string{toUint64(value): nextProto}})
	dissectRegistry.nextLayer[lowerProto] = spec.nextRules
}

// RegisterPostParseHook registers a hook called after a layer's fixed fields
// are parsed and the actual header size is computed. The hook receives the
// "extra" header bytes (e.g., TCP options, IP options) that fall between
// the fixed field boundary and the full header size.
func RegisterPostParseHook(proto string, hook PostParseHook) {
	specFor(proto).postParseHook = hook
	dissectRegistry.postParseHooks[proto] = hook
}

// RegisterNextLayerFunc registers a custom next-layer resolver for proto.
// It takes precedence over key-field / heuristic resolution and is used by
// protocols (such as MPLS) whose next layer must be inferred from the payload
// rather than a single header field.
func RegisterNextLayerFunc(proto string, fn NextLayerFunc) {
	specFor(proto).nextLayerFn = fn
	dissectRegistry.nextLayerFns[proto] = fn
}

// RegisterTunnelPayload marks a protocol as a tunnel whose payload starts
// with the given inner protocol. During dissection, when a tunnel layer is
// parsed, the remaining bytes are recursively dissected starting from
// innerProto.
func RegisterTunnelPayload(proto, innerProto string) {
	spec := specFor(proto)
	spec.tunnelPayload = innerProto
	spec.hasTunnel = true
	dissectRegistry.tunnelPayload[proto] = innerProto
}

// Dissect parses raw bytes into a structured Packet.
//
// The first layer is identified by calling startFn. Subsequent layers are
// resolved based on the lower layer's key field value or registered heuristics.
//
// For backward compatibility, startFn receives the full raw byte slice and
// returns the protocol name.
func Dissect(raw []byte, startFn func([]byte) (string, error)) (*Packet, error) {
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

	return dissect(raw, firstProto, 0)
}

// DissectByProto parses raw bytes starting from the named protocol. The
// protocol must have been registered via RegisterLayer.
func DissectByProto(raw []byte, firstProto string) (*Packet, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("packet: DissectByProto: empty input")
	}
	if _, ok := dissectRegistry.factories[firstProto]; !ok {
		return nil, fmt.Errorf("packet: DissectByProto: unknown protocol %q", firstProto)
	}
	return dissect(raw, firstProto, 0)
}

// dissect is the internal recursive dissection engine. depth tracks tunnel
// nesting to prevent infinite recursion on malformed packets.
func dissect(raw []byte, firstProto string, depth int) (*Packet, error) {
	if depth > maxTunnelDepth {
		return nil, fmt.Errorf("packet: Dissect: max tunnel depth %d exceeded", maxTunnelDepth)
	}

	// Keep the common four-layer stack in the packet allocation.
	stack := new(struct {
		Packet
		initial   [4]*Layer
		addresses [4]decodedAddress
	})
	pkt := &stack.Packet
	pkt.layers = stack.initial[:0]
	addresses := addressBuffer(stack.addresses[:])
	remaining := raw
	currentProto := firstProto

	for currentProto != "" {
		factory, ok := dissectRegistry.factories[currentProto]
		if !ok {
			break
		}

		layer := factory()
		spec := layerSpec(layer, currentProto)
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
		if spec != nil && spec.headerSizeFn != nil {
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

		if spec != nil && spec.postParseHook != nil {
			if actualHeaderSize > consumed {
				if err := spec.postParseHook(layer, remaining[consumed:actualHeaderSize]); err != nil {
					return nil, fmt.Errorf("packet: Dissect: layer %s post-parse: %w", currentProto, err)
				}
			}
		}

		pkt.Push(layer)
		remaining = remaining[actualHeaderSize:]

		// Check if this is a tunnel protocol — if so, recursively dissect the payload.
		if spec != nil && spec.hasTunnel {
			if len(remaining) == 0 {
				break
			}
			innerPkt, err := dissect(remaining, spec.tunnelPayload, depth+1)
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
		if spec != nil && spec.nextLayerFn != nil {
			if next := spec.nextLayerFn(layer, remaining); next != "" {
				currentProto = next
				continue
			}
		}
		currentProto = resolveNextLayerSpec(spec, layer)
		if nextSpec := dissectRegistry.specs[currentProto]; nextSpec != nil && nextSpec.payloadMatcher != nil && !nextSpec.payloadMatcher(remaining) {
			break
		}
	}

	// Wrap leftover bytes as Raw payload.
	if len(remaining) > 0 {
		rawLayer := makeRawLayer(remaining)
		pkt.Push(rawLayer)
	}

	return pkt, nil
}

func layerSpec(layer *Layer, proto string) *protoSpec {
	if layer != nil && layer.compact != nil {
		if layer.compact.layout.proto == proto {
			if spec := layer.compact.layout.spec.Load(); spec != nil {
				return spec
			}
		}
	}
	return dissectRegistry.specs[proto]
}

// resolveNextLayer determines the next upper-layer protocol based on the
// current layer's key field value.
func resolveNextLayer(proto string, layer *Layer) string {
	return resolveNextLayerSpec(dissectRegistry.specs[proto], layer)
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
func makeRawLayer(payload []byte) *Layer {
	factory, ok := dissectRegistry.factories["Raw"]
	if ok {
		layer := factory()
		_ = layer.Set("load", payload)
		return layer
	}
	layer := &Layer{
		proto:  "Raw",
		values: map[string]any{"load": payload},
	}
	return layer
}
