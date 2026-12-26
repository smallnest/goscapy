package packet

// BindingRule defines how an upper protocol layer binds to a field on its lower layer.
// When UpperProto is stacked on top of LowerProto, LowerProto's FieldName is
// automatically set to FieldValue.
type BindingRule struct {
	UpperProto string
	LowerProto string
	FieldName  string
	FieldValue any
}

// RegisterBinding registers a field binding between two adjacent protocol layers.
// When upper is stacked on lower, lower.FieldName is set to FieldValue.
// Must be called during init() only; not safe for concurrent use after startup.
func RegisterBinding(upper, lower, field string, value any) {
	spec := specFor(upper)
	if spec.bindings == nil {
		spec.bindings = make(map[string][]BindingRule)
	}
	spec.bindings[lower] = append(spec.bindings[lower], BindingRule{
		UpperProto: upper,
		LowerProto: lower,
		FieldName:  field,
		FieldValue: value,
	})
}

// applyBindings applies registered binding rules for the given layer pair.
func applyBindings(lower, upper *Layer) {
	var spec *protoSpec
	if upper.compact != nil {
		spec = upper.compact.layout.spec.Load()
	}
	if spec == nil {
		spec = dissectRegistry.specs[upper.proto]
	}
	if spec == nil {
		return
	}
	for _, rule := range spec.bindings[lower.proto] {
		_ = lower.Set(rule.FieldName, rule.FieldValue)
	}
}
