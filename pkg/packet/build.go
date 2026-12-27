package packet

// BuildHook writes a layer into buf and returns the number of bytes written.
// Hooks run from lower to upper layers after ordinary layers have been encoded.
// upperBytes has its final length but may still contain unencoded headers.
type BuildHook func(pkt *Packet, layerIdx int, upperBytes, buf []byte) (int, error)

// BuildHooks describes the optional stages of a protocol's build process.
type BuildHooks struct {
	// Prepare sets defaults after binding, before any layer is sized.
	Prepare func(*Layer) error
	// Encode replaces ordinary field serialization for this layer.
	Encode BuildHook
	// Finalize patches the encoded header after the payload is complete.
	// It must leave the payload and the header length unchanged.
	Finalize func(pkt *Packet, layerIdx int, payload, header []byte) error
}

// RegisterBuildHook replaces the protocol's build stages with a legacy encoder.
func RegisterBuildHook(proto string, hook BuildHook) { defaultRegistry.RegisterBuildHook(proto, hook) }

// RegisterBuildHook configures this registry only. See [RegisterBuildHook].
func (r *Registry) RegisterBuildHook(proto string, hook BuildHook) {
	r.RegisterBuildHooks(proto, BuildHooks{Encode: hook})
}

// RegisterBuildHooks replaces the protocol's build stages during initialization.
func RegisterBuildHooks(proto string, hooks BuildHooks) {
	defaultRegistry.RegisterBuildHooks(proto, hooks)
}

// RegisterBuildHooks configures this registry only. See [RegisterBuildHooks].
func (r *Registry) RegisterBuildHooks(proto string, hooks BuildHooks) { r.specFor(proto).build = hooks }
