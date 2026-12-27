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
// Re-registering the same upper/lower/field replaces its value, so module
// registration is idempotent. Configure registries before sharing them.
func RegisterBinding(upper, lower, field string, value any) {
	defaultRegistry.RegisterBinding(upper, lower, field, value)
}

// RegisterBinding configures this registry only. See [RegisterBinding].
func (r *Registry) RegisterBinding(upper, lower, field string, value any) {
	spec := r.specFor(upper)
	if spec.bindings == nil {
		spec.bindings = make(map[string][]BindingRule)
	}
	rules := spec.bindings[lower]
	for i := range rules {
		if rules[i].FieldName == field {
			rules[i].FieldValue = value
			return
		}
	}
	spec.bindings[lower] = append(rules, BindingRule{
		UpperProto: upper,
		LowerProto: lower,
		FieldName:  field,
		FieldValue: value,
	})
}

// applyBindings applies registered binding rules for the given layer pair.
func (r *Registry) applyBindings(lower, upper *Layer) {
	spec := r.specs[upper.proto]
	if spec == nil {
		return
	}
	for _, rule := range spec.bindings[lower.proto] {
		_ = lower.Set(rule.FieldName, rule.FieldValue)
	}
}
