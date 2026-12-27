package packet

import (
	"maps"
	"slices"
)

// Registry owns the definitions for one protocol stack. Configure it before
// sharing it with readers. Registration must not race with any other access.
// The zero value is an empty registry. Do not copy a Registry after use.
// To extend the imported protocols without affecting other callers, clone
// the default registry, register local rules, then share the frozen result.
//
//	r := packet.DefaultRegistry().Clone()
//	r.RegisterHeuristic("TCP", "dport", uint16(8088), "HTTP")
//	r.Freeze()
//	pkt, err := r.DissectByProto(frame, "Ethernet")
//
// Packets retain their registry for binding and building. Use [Registry.NewFrom]
// to construct packets in a custom registry. [Registry.Over] applies bindings
// and returns a packet bound to the registry. [Layer.Over] uses the default.
type Registry struct {
	specs  map[string]*protoSpec
	frozen bool
}

var defaultRegistry = NewRegistry()

// DefaultRegistry returns the registry used by the package-level functions.
// Only register global protocols during initialization.
func DefaultRegistry() *Registry { return defaultRegistry }

// NewRegistry creates an empty registry independent of the global protocols.
func NewRegistry() *Registry { return &Registry{specs: make(map[string]*protoSpec)} }

// Freeze prevents further registration. Subsequent Register calls panic.
func (r *Registry) Freeze() { r.frozen = true }

// Over stacks upper on lower, applies this registry's binding rules, and
// returns a packet bound to r.
func (r *Registry) Over(lower, upper *Layer) *Packet {
	r.applyBindings(lower, upper)
	return r.NewFrom(lower, upper)
}

// Clone copies the registration tables into a writable registry. Functions
// and reference-valued binding values are shared and must be safe to reuse.
func (r *Registry) Clone() *Registry {
	dst := NewRegistry()
	for name, spec := range r.specs {
		cp := *spec
		cp.nextRules = slices.Clone(spec.nextRules)
		for i, rule := range cp.nextRules {
			cp.nextRules[i].targets = maps.Clone(rule.targets)
		}
		cp.bindings = maps.Clone(spec.bindings)
		for lower, rules := range cp.bindings {
			cp.bindings[lower] = slices.Clone(rules)
		}
		dst.specs[name] = &cp
	}
	return dst
}

func (r *Registry) specFor(proto string) *protoSpec {
	if r.frozen {
		panic("packet: registration on frozen registry")
	}
	if r.specs == nil {
		r.specs = make(map[string]*protoSpec)
	}
	spec := r.specs[proto]
	if spec == nil {
		spec = &protoSpec{}
		r.specs[proto] = spec
	}
	return spec
}

type nextRule struct {
	field   string
	targets map[uint64]string
}

type protoSpec struct {
	build          BuildHooks
	factory        LayerFactory
	layout         *layout
	dissector      DissectorFunc
	nextRules      []nextRule
	bindings       map[string][]BindingRule
	headerSizeFn   HeaderSizeFunc
	payloadMatcher func([]byte) bool
	tunnelPayload  string
	hasTunnel      bool
	postParseHook  PostParseHook
	nextLayerFn    NextLayerFunc
}

// RegisterLayer registers a layer factory for the given protocol name.
func RegisterLayer(proto string, factory LayerFactory) { defaultRegistry.RegisterLayer(proto, factory) }

// RegisterLayer configures this registry only. See [RegisterLayer].
func (r *Registry) RegisterLayer(proto string, factory LayerFactory) {
	spec := r.specFor(proto)
	spec.factory = factory
	spec.layout = nil
	if factory != nil {
		if probe := factory(); probe != nil {
			spec.layout = probe.layout
		}
	}
}

// RegisterNextLayer registers a mapping from a key field value to the next
// upper-layer protocol name.
func RegisterNextLayer(proto string, keyValue uint64, nextProto string) {
	defaultRegistry.RegisterNextLayer(proto, keyValue, nextProto)
}

// RegisterNextLayer configures this registry only. See [RegisterNextLayer].
func (r *Registry) RegisterNextLayer(proto string, keyValue uint64, nextProto string) {
	r.specFor(proto).primaryRule().targets[keyValue] = nextProto
}

// RegisterKeyField selects the primary field used by RegisterNextLayer.
func RegisterKeyField(proto, fieldName string) { defaultRegistry.RegisterKeyField(proto, fieldName) }

// RegisterKeyField configures this registry only. See [RegisterKeyField].
func (r *Registry) RegisterKeyField(proto, fieldName string) {
	r.specFor(proto).primaryRule().field = fieldName
}

// RegisterNextLayer may run before RegisterKeyField.
func (spec *protoSpec) primaryRule() *nextRule {
	if len(spec.nextRules) == 0 {
		spec.nextRules = []nextRule{{targets: make(map[uint64]string)}}
	}

	return &spec.nextRules[0]
}

// RegisterHeaderSizeFunc registers a function that computes the actual wire
// header size for a protocol layer after its fields have been parsed.
func RegisterHeaderSizeFunc(proto string, fn HeaderSizeFunc) {
	defaultRegistry.RegisterHeaderSizeFunc(proto, fn)
}

// RegisterHeaderSizeFunc configures this registry only. See [RegisterHeaderSizeFunc].
func (r *Registry) RegisterHeaderSizeFunc(proto string, fn HeaderSizeFunc) {
	r.specFor(proto).headerSizeFn = fn
}

// RegisterDissector registers a protocol identification function that can
// determine the starting protocol from raw bytes.
func RegisterDissector(proto string, fn DissectorFunc) { defaultRegistry.RegisterDissector(proto, fn) }

// RegisterDissector configures this registry only. See [RegisterDissector].
func (r *Registry) RegisterDissector(proto string, fn DissectorFunc) {
	r.specFor(proto).dissector = fn
}

// RegisterPayloadMatcher validates inferred payloads before dissection.
// A failed match leaves the bytes as Raw. Explicit DissectByProto calls
// still parse the requested layer. Register matchers during init only.
func RegisterPayloadMatcher(proto string, match func([]byte) bool) {
	defaultRegistry.RegisterPayloadMatcher(proto, match)
}

// RegisterPayloadMatcher configures this registry only. See [RegisterPayloadMatcher].
func (r *Registry) RegisterPayloadMatcher(proto string, match func([]byte) bool) {
	r.specFor(proto).payloadMatcher = match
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
	defaultRegistry.RegisterHeuristic(lowerProto, field, value, nextProto)
}

// RegisterHeuristic configures this registry only. See [RegisterHeuristic].
func (r *Registry) RegisterHeuristic(lowerProto, field string, value any, nextProto string) {
	spec := r.specFor(lowerProto)
	primary := spec.primaryRule()
	if primary.field == "" {
		primary.field = field
	}
	for i := range spec.nextRules {
		if spec.nextRules[i].field == field {
			spec.nextRules[i].targets[toUint64(value)] = nextProto
			return
		}
	}
	spec.nextRules = append(spec.nextRules, nextRule{field, map[uint64]string{toUint64(value): nextProto}})
}

// RegisterPostParseHook registers a hook called after a layer's fixed fields
// are parsed and the actual header size is computed. The hook receives the
// "extra" header bytes (e.g., TCP options, IP options) that fall between
// the fixed field boundary and the full header size.
func RegisterPostParseHook(proto string, hook PostParseHook) {
	defaultRegistry.RegisterPostParseHook(proto, hook)
}

// RegisterPostParseHook configures this registry only. See [RegisterPostParseHook].
func (r *Registry) RegisterPostParseHook(proto string, hook PostParseHook) {
	r.specFor(proto).postParseHook = hook
}

// RegisterNextLayerFunc registers a custom next-layer resolver for proto.
// It takes precedence over key-field / heuristic resolution and is used by
// protocols (such as MPLS) whose next layer must be inferred from the payload
// rather than a single header field.
func RegisterNextLayerFunc(proto string, fn NextLayerFunc) {
	defaultRegistry.RegisterNextLayerFunc(proto, fn)
}

// RegisterNextLayerFunc configures this registry only. See [RegisterNextLayerFunc].
func (r *Registry) RegisterNextLayerFunc(proto string, fn NextLayerFunc) {
	r.specFor(proto).nextLayerFn = fn
}

// RegisterTunnelPayload marks a protocol as a tunnel whose payload starts
// with the given inner protocol. During dissection, when a tunnel layer is
// parsed, the remaining bytes are recursively dissected starting from
// innerProto.
func RegisterTunnelPayload(proto, innerProto string) {
	defaultRegistry.RegisterTunnelPayload(proto, innerProto)
}

// RegisterTunnelPayload configures this registry only. See [RegisterTunnelPayload].
func (r *Registry) RegisterTunnelPayload(proto, innerProto string) {
	spec := r.specFor(proto)
	spec.tunnelPayload = innerProto
	spec.hasTunnel = true
}

// Dissector returns the registered protocol detector, or nil if absent.
func (r *Registry) Dissector(proto string) DissectorFunc {
	if spec := r.specs[proto]; spec != nil {
		return spec.dissector
	}
	return nil
}
