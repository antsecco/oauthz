package provider

import (
	"context"
	"fmt"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// base holds the API client every resource is configured with.
type base struct {
	client *Client
}

func (b *base) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *provider.Client, got %T", req.ProviderData))
		return
	}
	b.client = c
}

// ready reports whether the provider was configured; it is not while its
// endpoint or token are still unknown.
func (b *base) ready(diags *diag.Diagnostics) bool {
	if b.client == nil {
		diags.AddError("oauthz provider not configured", "The provider's endpoint and token must be known before resources can be changed.")
		return false
	}
	return true
}

func importByID(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func esc(s string) string { return url.PathEscape(s) }

// sameID reports whether the API answered for the object asked for; state
// is not overwritten with another object's, or an empty, answer.
func sameID(diags *diag.Diagnostics, summary, want, got string) bool {
	if got != want {
		diags.AddError(summary, fmt.Sprintf("the API answered with object %q, not %q", got, want))
		return false
	}
	return true
}

// str is the state value of an optional string the API may answer as null or
// "": an unset value stays null and an empty one stays empty, as configured.
func str(prior types.String, v *string) types.String {
	if v == nil || *v == "" {
		if !prior.IsUnknown() && (prior.IsNull() || prior.ValueString() == "") {
			return prior
		}
		if v == nil {
			return types.StringNull()
		}
	}
	return types.StringValue(*v)
}

// boolean is the state value of an optional flag the API answers as null when
// it was never set: null and false mean the same, so the configured one stays.
func boolean(prior types.Bool, v *bool) types.Bool {
	if v == nil || !*v {
		if !prior.IsUnknown() && (prior.IsNull() || !prior.ValueBool()) {
			return prior
		}
		return types.BoolValue(false)
	}
	return types.BoolValue(true)
}

// list is the state value of a list of strings the API may answer as null or
// []: as with str, an unset list stays null and an empty one stays empty.
func list(prior types.List, v []string) types.List {
	if len(v) == 0 && !prior.IsUnknown() && (prior.IsNull() || len(prior.Elements()) == 0) {
		return prior
	}
	elems := make([]attr.Value, len(v))
	for i, s := range v {
		elems[i] = types.StringValue(s)
	}
	return types.ListValueMust(types.StringType, elems)
}

// values is a known list's values, or nil when it is null or unknown.
func values(l types.List) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(l.Elements()))
	for _, e := range l.Elements() {
		out = append(out, e.(types.String).ValueString())
	}
	return out
}
