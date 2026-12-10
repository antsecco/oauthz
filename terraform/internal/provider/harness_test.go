package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// harness drives the provider over the plugin protocol the way Terraform core
// does (validate, plan, apply, read, import) and enforces core's rules: the
// applied state matches every known planned value, unknowns become known, and
// a plan right after apply proposes no change.
type harness struct {
	t        *testing.T
	ctx      context.Context
	srv      tfprotov6.ProviderServer
	provider tftypes.Object
	schemas  map[string]tftypes.Object
	computed map[string]map[string]bool
	states   map[string]tftypes.Value
	types    map[string]string // resource type of each state
}

// unknown marks a value as known only after apply.
type unknown struct{}

func newHarness(t *testing.T) *harness {
	t.Helper()
	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, ctx: context.Background(), srv: srv, schemas: map[string]tftypes.Object{}, computed: map[string]map[string]bool{}, states: map[string]tftypes.Value{}, types: map[string]string{}}
	resp, err := srv.GetProviderSchema(h.ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil || len(resp.Diagnostics) > 0 {
		t.Fatalf("schema: %v %v", err, resp.Diagnostics)
	}
	h.provider = resp.Provider.ValueType().(tftypes.Object)
	for name, s := range resp.ResourceSchemas {
		h.schemas[name] = s.ValueType().(tftypes.Object)
		h.computed[name] = map[string]bool{}
		for _, a := range s.Block.Attributes {
			if a.Computed {
				h.computed[name][a.Name] = true
			}
		}
	}
	return h
}

func value(t tftypes.Type, v any) tftypes.Value {
	switch x := v.(type) {
	case nil:
		return tftypes.NewValue(t, nil)
	case unknown:
		return tftypes.NewValue(t, tftypes.UnknownValue)
	case []string:
		elems := make([]tftypes.Value, len(x))
		for i, s := range x {
			elems[i] = tftypes.NewValue(tftypes.String, s)
		}
		return tftypes.NewValue(t, elems)
	default:
		return tftypes.NewValue(t, x)
	}
}

func object(t tftypes.Object, attrs map[string]any) tftypes.Value {
	vals := map[string]tftypes.Value{}
	for name, typ := range t.AttributeTypes {
		vals[name] = value(typ, attrs[name])
	}
	for name := range attrs {
		if _, ok := t.AttributeTypes[name]; !ok {
			panic("no attribute " + name)
		}
	}
	return tftypes.NewValue(t, vals)
}

func dyn(t tftypes.Type, v tftypes.Value) *tfprotov6.DynamicValue {
	d, err := tfprotov6.NewDynamicValue(t, v)
	if err != nil {
		panic(err)
	}
	return &d
}

func undyn(t tftypes.Type, d *tfprotov6.DynamicValue) tftypes.Value {
	if d == nil {
		return tftypes.NewValue(t, nil)
	}
	v, err := d.Unmarshal(t)
	if err != nil {
		panic(err)
	}
	return v
}

// sensitive attributes are never printed: a failing live test must not log a secret.
var sensitive = map[string]bool{"client_secret": true, "token": true}

func show(name string, v tftypes.Value) string {
	if sensitive[name] && !v.IsNull() {
		return "(sensitive value)"
	}
	return v.String()
}

// differences names each attribute that differs between state and plan, with both values unless sensitive.
func differences(state, plan tftypes.Value) string {
	sa, pa := attrs(state), attrs(plan)
	var out []string
	for name, s := range sa {
		if p := pa[name]; !s.Equal(p) {
			out = append(out, fmt.Sprintf("%s: state %s, plan %s", name, show(name, s), show(name, p)))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

func attrs(v tftypes.Value) map[string]tftypes.Value {
	m := map[string]tftypes.Value{}
	if v.IsNull() {
		return m
	}
	if err := v.As(&m); err != nil {
		panic(err)
	}
	return m
}

// problems is the diagnostics' errors as text, empty when there are none.
func problems(ds []*tfprotov6.Diagnostic) string {
	var out []string
	for _, d := range ds {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			out = append(out, d.Summary+": "+d.Detail)
		}
	}
	return strings.Join(out, "; ")
}

func (h *harness) configure(cfg map[string]any) string {
	resp, err := h.srv.ConfigureProvider(h.ctx, &tfprotov6.ConfigureProviderRequest{TerraformVersion: "1.9.0", Config: dyn(h.provider, object(h.provider, cfg))})
	if err != nil {
		h.t.Fatal(err)
	}
	return problems(resp.Diagnostics)
}

// proposed is core's proposed new state: the config, with computed attributes
// left unset taken from the prior state.
func (h *harness) proposed(typ string, prior, config tftypes.Value) tftypes.Value {
	p, c := attrs(prior), attrs(config)
	out := map[string]tftypes.Value{}
	for name, v := range c {
		if v.IsNull() && h.computed[typ][name] && !prior.IsNull() {
			out[name] = p[name]
		} else {
			out[name] = v
		}
	}
	return tftypes.NewValue(h.schemas[typ], out)
}

func (h *harness) plan(typ string, prior, config tftypes.Value) (tftypes.Value, bool, string) {
	t := h.schemas[typ]
	proposed := tftypes.NewValue(t, nil)
	if !config.IsNull() {
		proposed = h.proposed(typ, prior, config)
	}
	resp, err := h.srv.PlanResourceChange(h.ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName: typ, PriorState: dyn(t, prior), ProposedNewState: dyn(t, proposed), Config: dyn(t, config),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return undyn(t, resp.PlannedState), len(resp.RequiresReplace) > 0, problems(resp.Diagnostics)
}

func (h *harness) applyPlanned(typ string, prior, planned, config tftypes.Value) (tftypes.Value, string) {
	t := h.schemas[typ]
	resp, err := h.srv.ApplyResourceChange(h.ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: typ, PriorState: dyn(t, prior), PlannedState: dyn(t, planned), Config: dyn(t, config),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if msg := problems(resp.Diagnostics); msg != "" {
		return prior, msg
	}
	got := undyn(t, resp.NewState)
	// Core: every known planned value is kept, and nothing stays unknown.
	pa, ga := attrs(planned), attrs(got)
	for name, want := range pa {
		if want.IsFullyKnown() && !want.Equal(ga[name]) {
			h.t.Fatalf("%s.%s: provider produced inconsistent result: planned %s, applied %s", typ, name, show(name, want), show(name, ga[name]))
		}
		if !ga[name].IsFullyKnown() {
			h.t.Fatalf("%s.%s: still unknown after apply", typ, name)
		}
	}
	return got, ""
}

// apply converges resource `name` to config, as `terraform apply` would, and
// reports whether it was replaced. It fails the test on any error.
func (h *harness) apply(name, typ string, cfg map[string]any) bool {
	h.t.Helper()
	replaced, msg := h.tryApply(name, typ, cfg)
	if msg != "" {
		h.t.Fatalf("apply %s: %s", name, msg)
	}
	return replaced
}

// tryApply is apply that returns the error instead.
func (h *harness) tryApply(name, typ string, cfg map[string]any) (bool, string) {
	h.t.Helper()
	t := h.schemas[typ]
	prior, ok := h.states[name]
	if !ok {
		prior = tftypes.NewValue(t, nil)
	}
	config := object(t, cfg)
	planned, replace, msg := h.plan(typ, prior, config)
	if msg != "" {
		return false, msg
	}
	if replace && !prior.IsNull() {
		if msg := h.destroy(name, typ); msg != "" {
			return false, msg
		}
		prior = tftypes.NewValue(t, nil)
		if planned, _, msg = h.plan(typ, prior, config); msg != "" {
			return false, msg
		}
	}
	got, msg := h.applyPlanned(typ, prior, planned, config)
	if msg != "" {
		return false, msg
	}
	h.states[name] = got
	h.types[name] = typ
	h.refresh(name, typ)
	if after, again, msg := h.plan(typ, h.states[name], config); msg != "" || again || !after.Equal(h.states[name]) {
		h.t.Fatalf("%s: plan after apply is not empty (replace %v, %s): %s", name, again, msg, differences(h.states[name], after))
	}
	return replace, ""
}

// refresh reads the resource, as `terraform plan` does first; it reports whether it still exists.
func (h *harness) refresh(name, typ string) bool {
	h.t.Helper()
	t := h.schemas[typ]
	resp, err := h.srv.ReadResource(h.ctx, &tfprotov6.ReadResourceRequest{TypeName: typ, CurrentState: dyn(t, h.states[name])})
	if err != nil {
		h.t.Fatal(err)
	}
	if msg := problems(resp.Diagnostics); msg != "" {
		h.t.Fatalf("read %s: %s", name, msg)
	}
	got := undyn(t, resp.NewState)
	if got.IsNull() {
		delete(h.states, name)
		return false
	}
	h.states[name] = got
	h.types[name] = typ
	return true
}

func (h *harness) destroy(name, typ string) string {
	t := h.schemas[typ]
	prior := h.states[name]
	null := tftypes.NewValue(t, nil)
	planned, _, msg := h.plan(typ, prior, null)
	if msg != "" {
		return msg
	}
	if _, msg := h.applyPlanned(typ, prior, planned, null); msg != "" {
		return msg
	}
	delete(h.states, name)
	return ""
}

// importState imports `id` as resource `name`, as `terraform import` does.
func (h *harness) importState(name, typ, id string) string {
	t := h.schemas[typ]
	resp, err := h.srv.ImportResourceState(h.ctx, &tfprotov6.ImportResourceStateRequest{TypeName: typ, ID: id})
	if err != nil {
		h.t.Fatal(err)
	}
	if msg := problems(resp.Diagnostics); msg != "" {
		return msg
	}
	read, err := h.srv.ReadResource(h.ctx, &tfprotov6.ReadResourceRequest{TypeName: typ, CurrentState: resp.ImportedResources[0].State})
	if err != nil {
		h.t.Fatal(err)
	}
	if msg := problems(read.Diagnostics); msg != "" {
		return msg
	}
	got := undyn(t, read.NewState)
	if got.IsNull() {
		return "imported object does not exist"
	}
	h.states[name] = got
	h.types[name] = typ
	return ""
}

// get is an attribute of resource `name`'s state, as a Go value.
func (h *harness) get(name, attr string) any {
	h.t.Helper()
	v, ok := attrs(h.states[name])[attr]
	if !ok {
		h.t.Fatalf("%s has no attribute %s", name, attr)
	}
	if v.IsNull() {
		return nil
	}
	switch {
	case v.Type().Is(tftypes.String):
		var s string
		_ = v.As(&s)
		return s
	case v.Type().Is(tftypes.Bool):
		var b bool
		_ = v.As(&b)
		return b
	default:
		var elems []tftypes.Value
		_ = v.As(&elems)
		out := []string{}
		for _, e := range elems {
			var s string
			_ = e.As(&s)
			out = append(out, s)
		}
		return out
	}
}

func (h *harness) str(name, attr string) string {
	h.t.Helper()
	s, _ := h.get(name, attr).(string)
	return s
}
