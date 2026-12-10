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

type projectResource struct{ base }

type projectModel struct {
	ID    types.String `tfsdk:"id"`
	OrgID types.String `tfsdk:"org_id"`
	Slug  types.String `tfsdk:"slug"`
	Name  types.String `tfsdk:"name"`
}

type projectJSON struct {
	ID    string `json:"id"`
	OrgID string `json:"org_id"`
	Slug  string `json:"slug"`
	Name  string `json:"name"`
}

func newProjectResource() resource.Resource { return &projectResource{} }

func (r *projectResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_project"
}

func (r *projectResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "A project: a group of apps owned by an organization.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description:   "The project's id.",
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"org_id": schema.StringAttribute{Description: "The owning organization's id. Changing it replaces the project.", Required: true, PlanModifiers: replace},
			"slug":   schema.StringAttribute{Description: "Short name, unique in the organization. Changing it replaces the project.", Required: true, PlanModifiers: replace},
			"name":   schema.StringAttribute{Description: "Display name.", Required: true},
		},
	}
}

func (m *projectModel) set(p projectJSON) {
	m.ID = types.StringValue(p.ID)
	m.OrgID = types.StringValue(p.OrgID)
	m.Slug = types.StringValue(p.Slug)
	m.Name = types.StringValue(p.Name)
}

func (r *projectResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan projectModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	body := map[string]any{"org_id": plan.OrgID.ValueString(), "slug": plan.Slug.ValueString(), "name": plan.Name.ValueString()}
	var out projectJSON
	if err := r.client.Do(ctx, http.MethodPost, "/api/v1/projects", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating the project", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *projectResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state projectModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	var out projectJSON
	if err := r.client.Do(ctx, http.MethodGet, "/api/v1/projects/"+esc(state.ID.ValueString()), nil, &out); err != nil {
		if IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Reading the project", err.Error())
		return
	}
	if !sameID(&resp.Diagnostics, "Reading the project", state.ID.ValueString(), out.ID) {
		return
	}
	state.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *projectResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan projectModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	var out projectJSON
	if err := r.client.Do(ctx, http.MethodPatch, "/api/v1/projects/"+esc(plan.ID.ValueString()), map[string]any{"name": plan.Name.ValueString()}, &out); err != nil {
		resp.Diagnostics.AddError("Updating the project", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *projectResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state projectModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if err := r.client.Do(ctx, http.MethodDelete, "/api/v1/projects/"+esc(state.ID.ValueString()), nil, nil); err != nil && !IsNotFound(err) {
		resp.Diagnostics.AddError("Deleting the project", err.Error())
	}
}

func (r *projectResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importByID(ctx, req, resp)
}
