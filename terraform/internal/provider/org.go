package provider

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type orgResource struct{ base }

type orgModel struct {
	ID       types.String `tfsdk:"id"`
	Slug     types.String `tfsdk:"slug"`
	Name     types.String `tfsdk:"name"`
	ParentID types.String `tfsdk:"parent_id"`
}

type orgJSON struct {
	ID       string  `json:"id"`
	Slug     string  `json:"slug"`
	Name     string  `json:"name"`
	ParentID *string `json:"parent_id"`
}

func newOrgResource() resource.Resource { return &orgResource{} }

func (r *orgResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_org"
}

func (r *orgResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "An organization: a customer, a team or any group of users, optionally inside a parent organization.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "The organization's id.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"slug":      schema.StringAttribute{Description: "Short name, unique in the tenant. Changing it replaces the organization.", Required: true, PlanModifiers: replace},
			"name":      schema.StringAttribute{Description: "Display name.", Required: true},
			"parent_id": schema.StringAttribute{Description: "The parent organization's id. Changing it replaces the organization.", Optional: true, PlanModifiers: replace},
		},
	}
}

func (m *orgModel) set(o orgJSON) {
	m.ID = types.StringValue(o.ID)
	m.Slug = types.StringValue(o.Slug)
	m.Name = types.StringValue(o.Name)
	m.ParentID = str(m.ParentID, o.ParentID)
}

func (r *orgResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan orgModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	body := map[string]any{"slug": plan.Slug.ValueString(), "name": plan.Name.ValueString()}
	if v := plan.ParentID.ValueString(); v != "" {
		body["parent_id"] = v
	}
	var out orgJSON
	if err := r.client.Do(ctx, http.MethodPost, "/api/v1/orgs", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating the organization", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *orgResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state orgModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	var out orgJSON
	if err := r.client.Do(ctx, http.MethodGet, "/api/v1/orgs/"+esc(state.ID.ValueString()), nil, &out); err != nil {
		if IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Reading the organization", err.Error())
		return
	}
	if !sameID(&resp.Diagnostics, "Reading the organization", state.ID.ValueString(), out.ID) {
		return
	}
	state.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *orgResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan orgModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	var out orgJSON
	if err := r.client.Do(ctx, http.MethodPatch, "/api/v1/orgs/"+esc(plan.ID.ValueString()), map[string]any{"name": plan.Name.ValueString()}, &out); err != nil {
		resp.Diagnostics.AddError("Updating the organization", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *orgResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state orgModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if err := r.client.Do(ctx, http.MethodDelete, "/api/v1/orgs/"+esc(state.ID.ValueString()), nil, nil); err != nil && !IsNotFound(err) {
		resp.Diagnostics.AddError("Deleting the organization", err.Error())
	}
}

func (r *orgResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importByID(ctx, req, resp)
}
