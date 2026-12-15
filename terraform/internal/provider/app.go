package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type appResource struct{ base }

type appModel struct {
	ID                         types.String `tfsdk:"id"`
	ProjectID                  types.String `tfsdk:"project_id"`
	Name                       types.String `tfsdk:"name"`
	AppType                    types.String `tfsdk:"app_type"`
	Description                types.String `tfsdk:"description"`
	RedirectURIs               types.List   `tfsdk:"redirect_uris"`
	PostLogoutRedirectURIs     types.List   `tfsdk:"post_logout_redirect_uris"`
	AllowedScopes              types.List   `tfsdk:"allowed_scopes"`
	GrantTypes                 types.List   `tfsdk:"grant_types"`
	AllowedOrgs                types.List   `tfsdk:"allowed_orgs"`
	AuthorizationDetailsTypes  types.List   `tfsdk:"authorization_details_types"`
	RequireConsent             types.Bool   `tfsdk:"require_consent"`
	RequireDPoP                types.Bool   `tfsdk:"require_dpop"`
	RequirePAR                 types.Bool   `tfsdk:"require_par"`
	RequireSignedRequestObject types.Bool   `tfsdk:"require_signed_request_object"`
	BackchannelLogoutURI       types.String `tfsdk:"backchannel_logout_uri"`
	FrontchannelLogoutURI      types.String `tfsdk:"frontchannel_logout_uri"`
	ResourceURI                types.String `tfsdk:"resource_uri"`
	TokenEndpointAuthMethod    types.String `tfsdk:"token_endpoint_auth_method"`
	JWKS                       types.String `tfsdk:"jwks"`
	TLSSubjectDN               types.String `tfsdk:"tls_client_auth_subject_dn"`
	TLSSanDNS                  types.String `tfsdk:"tls_client_auth_san_dns"`
	TLSSanURI                  types.String `tfsdk:"tls_client_auth_san_uri"`
	TLSSanIP                   types.String `tfsdk:"tls_client_auth_san_ip"`
	TLSSanEmail                types.String `tfsdk:"tls_client_auth_san_email"`
	CertBoundTokens            types.Bool   `tfsdk:"tls_client_certificate_bound_access_tokens"`
	DeliveryMode               types.String `tfsdk:"backchannel_token_delivery_mode"`
	NotificationEndpoint       types.String `tfsdk:"backchannel_client_notification_endpoint"`
	UserNotification           types.String `tfsdk:"backchannel_user_notification"`
	ClientID                   types.String `tfsdk:"client_id"`
	ClientSecret               types.String `tfsdk:"client_secret"`
	Confidential               types.Bool   `tfsdk:"confidential"`
}

type appJSON struct {
	ID                         string          `json:"id"`
	ProjectID                  string          `json:"project_id"`
	Name                       string          `json:"name"`
	AppType                    string          `json:"app_type"`
	Description                *string         `json:"description"`
	RedirectURIs               []string        `json:"redirect_uris"`
	PostLogoutRedirectURIs     []string        `json:"post_logout_redirect_uris"`
	AllowedScopes              []string        `json:"allowed_scopes"`
	GrantTypes                 []string        `json:"grant_types"`
	AllowedOrgs                []string        `json:"allowed_orgs"`
	AuthorizationDetailsTypes  []string        `json:"authorization_details_types"`
	RequireConsent             *bool           `json:"require_consent"`
	RequireDPoP                *bool           `json:"require_dpop"`
	RequirePAR                 *bool           `json:"require_par"`
	RequireSignedRequestObject *bool           `json:"require_signed_request_object"`
	BackchannelLogoutURI       *string         `json:"backchannel_logout_uri"`
	FrontchannelLogoutURI      *string         `json:"frontchannel_logout_uri"`
	ResourceURI                *string         `json:"resource_uri"`
	TokenEndpointAuthMethod    *string         `json:"token_endpoint_auth_method"`
	JWKS                       json.RawMessage `json:"jwks"`
	TLSSubjectDN               *string         `json:"tls_client_auth_subject_dn"`
	TLSSanDNS                  *string         `json:"tls_client_auth_san_dns"`
	TLSSanURI                  *string         `json:"tls_client_auth_san_uri"`
	TLSSanIP                   *string         `json:"tls_client_auth_san_ip"`
	TLSSanEmail                *string         `json:"tls_client_auth_san_email"`
	CertBoundTokens            *bool           `json:"tls_client_certificate_bound_access_tokens"`
	DeliveryMode               *string         `json:"backchannel_token_delivery_mode"`
	NotificationEndpoint       *string         `json:"backchannel_client_notification_endpoint"`
	UserNotification           *string         `json:"backchannel_user_notification"`
	ClientID                   string          `json:"client_id"`
	ClientSecret               *string         `json:"client_secret"`
	Confidential               bool            `json:"confidential"`
}

func newAppResource() resource.Resource { return &appResource{} }

func (r *appResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_app"
}

func (r *appResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	strs := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{Description: desc, ElementType: types.StringType, Optional: true}
	}
	flag := func(desc string) schema.BoolAttribute { return schema.BoolAttribute{Description: desc, Optional: true} }
	opt := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Description: desc, Optional: true}
	}
	resp.Schema = schema.Schema{
		Description: "An OAuth 2.0 / OpenID Connect client in a project.",
		Attributes: map[string]schema.Attribute{
			"id":         schema.StringAttribute{Description: "The app's id.", Computed: true, PlanModifiers: keep},
			"project_id": schema.StringAttribute{Description: "The project's id. Changing it replaces the app.", Required: true, PlanModifiers: replace},
			"name":       schema.StringAttribute{Description: "Display name, shown on the consent screen.", Required: true},
			"app_type": schema.StringAttribute{
				Description:   "web, spa, native, service or device. Changing it replaces the app.",
				Required:      true,
				PlanModifiers: replace,
			},
			"description":               opt("Description."),
			"redirect_uris":             strs("Allowed redirect URIs."),
			"post_logout_redirect_uris": strs("Allowed post-logout redirect URIs."),
			"allowed_scopes":            strs("Scopes the app may request beyond the standard OpenID Connect ones."),
			"grant_types": schema.ListAttribute{
				Description:   "Grant types; defaults to the app type's usual grants.",
				ElementType:   types.StringType,
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
			},
			"allowed_orgs":                               strs("Organization ids whose members may sign in; empty allows every organization."),
			"authorization_details_types":                strs("authorization_details types (RFC 9396) the app may request; the tenant must declare them."),
			"require_consent":                            flag("Ask users to consent on every sign-in."),
			"require_dpop":                               flag("Accept only DPoP-bound tokens (RFC 9449)."),
			"require_par":                                flag("Accept only pushed authorization requests (RFC 9126)."),
			"require_signed_request_object":              flag("Accept only signed request objects (RFC 9101)."),
			"backchannel_logout_uri":                     opt("Back-channel logout URI."),
			"frontchannel_logout_uri":                    opt("Front-channel logout URI."),
			"resource_uri":                               opt("Resource indicator (RFC 8707) tokens for this app are issued to."),
			"token_endpoint_auth_method":                 opt("Client authentication at the token endpoint, e.g. private_key_jwt."),
			"jwks":                                       opt("The app's public keys as a JWK Set (JSON), e.g. jsonencode({ keys = [...] }); for self_signed_tls_client_auth, keys with the certificate in x5c."),
			"tls_client_auth_subject_dn":                 opt("tls_client_auth (RFC 8705): the certificate's subject DN (RFC 4514). Set one tls_client_auth_* subject."),
			"tls_client_auth_san_dns":                    opt("tls_client_auth: a DNS name in the certificate's subject alternative names."),
			"tls_client_auth_san_uri":                    opt("tls_client_auth: a URI in the certificate's subject alternative names."),
			"tls_client_auth_san_ip":                     opt("tls_client_auth: an IP address in the certificate's subject alternative names."),
			"tls_client_auth_san_email":                  opt("tls_client_auth: an email address in the certificate's subject alternative names."),
			"tls_client_certificate_bound_access_tokens": flag("Bind the app's tokens to its TLS client certificate (RFC 8705)."),
			"backchannel_token_delivery_mode":            opt("CIBA token delivery: poll or ping (null: poll)."),
			"backchannel_client_notification_endpoint":   opt("CIBA ping mode: the URL called once the user decides."),
			"backchannel_user_notification": schema.StringAttribute{
				Description: "How a CIBA request reaches the user: email, sms or actions (an Actions target delivers the audited event).",
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("email"),
			},
			"client_id": schema.StringAttribute{Description: "The OAuth client_id.", Computed: true, PlanModifiers: keep},
			"client_secret": schema.StringAttribute{
				Description:   "The client secret of a confidential app, known only to the run that created it (null after import).",
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: keep,
			},
			"confidential": schema.BoolAttribute{
				Description:   "Whether the app authenticates at the token endpoint.",
				Computed:      true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

// body is the create or update request: every argument, with unset ones sent
// as empty (lists, flags) or null (strings), so removing one clears it.
func (m *appModel) body(create bool) (map[string]any, error) {
	b := map[string]any{
		"name":                                       m.Name.ValueString(),
		"redirect_uris":                              orEmpty(values(m.RedirectURIs)),
		"post_logout_redirect_uris":                  orEmpty(values(m.PostLogoutRedirectURIs)),
		"allowed_scopes":                             orEmpty(values(m.AllowedScopes)),
		"allowed_orgs":                               orEmpty(values(m.AllowedOrgs)),
		"authorization_details_types":                orEmpty(values(m.AuthorizationDetailsTypes)),
		"require_consent":                            m.RequireConsent.ValueBool(),
		"require_dpop":                               m.RequireDPoP.ValueBool(),
		"require_par":                                m.RequirePAR.ValueBool(),
		"require_signed_request_object":              m.RequireSignedRequestObject.ValueBool(),
		"description":                                nullable(m.Description),
		"backchannel_logout_uri":                     nullable(m.BackchannelLogoutURI),
		"frontchannel_logout_uri":                    nullable(m.FrontchannelLogoutURI),
		"resource_uri":                               nullable(m.ResourceURI),
		"token_endpoint_auth_method":                 nullable(m.TokenEndpointAuthMethod),
		"tls_client_auth_subject_dn":                 nullable(m.TLSSubjectDN),
		"tls_client_auth_san_dns":                    nullable(m.TLSSanDNS),
		"tls_client_auth_san_uri":                    nullable(m.TLSSanURI),
		"tls_client_auth_san_ip":                     nullable(m.TLSSanIP),
		"tls_client_auth_san_email":                  nullable(m.TLSSanEmail),
		"tls_client_certificate_bound_access_tokens": m.CertBoundTokens.ValueBool(),
		"backchannel_token_delivery_mode":            nullable(m.DeliveryMode),
		"backchannel_client_notification_endpoint":   nullable(m.NotificationEndpoint),
		"backchannel_user_notification":              nullable(m.UserNotification),
	}
	if create {
		b["app_type"] = m.AppType.ValueString()
	}
	if g := values(m.GrantTypes); g != nil {
		b["grant_types"] = g
	}
	b["jwks"] = nil
	if s := m.JWKS.ValueString(); s != "" {
		v, err := exact([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("jwks is not JSON: %w", err)
		}
		if _, ok := v.(map[string]any); !ok {
			// "null" would clear the keys while the plan says it holds text; leave jwks unset to clear it.
			return nil, fmt.Errorf("jwks must be a JSON object (a JWK Set), not %s", s)
		}
		// The text as written: decoding into float64 would round large integers.
		b["jwks"] = json.RawMessage(s)
	}
	if create {
		// Create takes no nulls: leave unset strings out.
		for k, v := range b {
			if v == nil {
				delete(b, k)
			}
		}
	}
	return b, nil
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nullable(s types.String) any {
	if s.IsNull() || s.IsUnknown() {
		return nil
	}
	return s.ValueString()
}

func (m *appModel) set(a appJSON) {
	m.ID = types.StringValue(a.ID)
	m.ProjectID = types.StringValue(a.ProjectID)
	m.Name = types.StringValue(a.Name)
	m.AppType = types.StringValue(a.AppType)
	m.Description = str(m.Description, a.Description)
	m.RedirectURIs = list(m.RedirectURIs, a.RedirectURIs)
	m.PostLogoutRedirectURIs = list(m.PostLogoutRedirectURIs, a.PostLogoutRedirectURIs)
	m.AllowedScopes = list(m.AllowedScopes, a.AllowedScopes)
	m.GrantTypes = list(m.GrantTypes, a.GrantTypes)
	m.AllowedOrgs = list(m.AllowedOrgs, a.AllowedOrgs)
	m.AuthorizationDetailsTypes = list(m.AuthorizationDetailsTypes, a.AuthorizationDetailsTypes)
	m.RequireConsent = boolean(m.RequireConsent, a.RequireConsent)
	m.RequireDPoP = boolean(m.RequireDPoP, a.RequireDPoP)
	m.RequirePAR = boolean(m.RequirePAR, a.RequirePAR)
	m.RequireSignedRequestObject = boolean(m.RequireSignedRequestObject, a.RequireSignedRequestObject)
	m.BackchannelLogoutURI = str(m.BackchannelLogoutURI, a.BackchannelLogoutURI)
	m.FrontchannelLogoutURI = str(m.FrontchannelLogoutURI, a.FrontchannelLogoutURI)
	m.ResourceURI = str(m.ResourceURI, a.ResourceURI)
	m.TokenEndpointAuthMethod = str(m.TokenEndpointAuthMethod, a.TokenEndpointAuthMethod)
	m.JWKS = jwks(m.JWKS, a.JWKS)
	m.TLSSubjectDN = str(m.TLSSubjectDN, a.TLSSubjectDN)
	m.TLSSanDNS = str(m.TLSSanDNS, a.TLSSanDNS)
	m.TLSSanURI = str(m.TLSSanURI, a.TLSSanURI)
	m.TLSSanIP = str(m.TLSSanIP, a.TLSSanIP)
	m.TLSSanEmail = str(m.TLSSanEmail, a.TLSSanEmail)
	m.CertBoundTokens = boolean(m.CertBoundTokens, a.CertBoundTokens)
	m.DeliveryMode = str(m.DeliveryMode, a.DeliveryMode)
	m.NotificationEndpoint = str(m.NotificationEndpoint, a.NotificationEndpoint)
	m.UserNotification = str(m.UserNotification, a.UserNotification)
	m.ClientID = types.StringValue(a.ClientID)
	m.Confidential = types.BoolValue(a.Confidential)
	if a.ClientSecret != nil {
		m.ClientSecret = types.StringValue(*a.ClientSecret)
	} else if m.ClientSecret.IsUnknown() {
		m.ClientSecret = types.StringNull()
	}
}

// jwks keeps the configured text while it means the same JSON as the API's.
func jwks(prior types.String, raw json.RawMessage) types.String {
	got, err := exact(raw)
	if err != nil || got == nil {
		if !prior.IsUnknown() && prior.ValueString() == "" {
			return prior
		}
		return types.StringNull()
	}
	if !prior.IsNull() && !prior.IsUnknown() {
		if had, err := exact([]byte(prior.ValueString())); err == nil && reflect.DeepEqual(had, got) {
			return prior
		}
	}
	return types.StringValue(string(raw))
}

// exact decodes JSON keeping numbers as their text, so that values that
// differ only beyond float64's precision do not compare equal.
func exact(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("more than one JSON value")
	}
	return v, nil
}

func (r *appResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan appModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	body, err := plan.body(true)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("jwks"), "Invalid jwks", err.Error())
		return
	}
	var out appJSON
	if err := r.client.Do(ctx, http.MethodPost, "/api/v1/projects/"+esc(plan.ProjectID.ValueString())+"/apps", body, &out); err != nil {
		resp.Diagnostics.AddError("Creating the app", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *appResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state appModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	var out appJSON
	if err := r.client.Do(ctx, http.MethodGet, "/api/v1/apps/"+esc(state.ID.ValueString()), nil, &out); err != nil {
		if IsNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Reading the app", err.Error())
		return
	}
	if !sameID(&resp.Diagnostics, "Reading the app", state.ID.ValueString(), out.ID) {
		return
	}
	state.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *appResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan appModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	body, err := plan.body(false)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("jwks"), "Invalid jwks", err.Error())
		return
	}
	var out appJSON
	if err := r.client.Do(ctx, http.MethodPatch, "/api/v1/apps/"+esc(plan.ID.ValueString()), body, &out); err != nil {
		resp.Diagnostics.AddError("Updating the app", err.Error())
		return
	}
	plan.set(out)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *appResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state appModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if err := r.client.Do(ctx, http.MethodDelete, "/api/v1/apps/"+esc(state.ID.ValueString()), nil, nil); err != nil && !IsNotFound(err) {
		resp.Diagnostics.AddError("Deleting the app", err.Error())
	}
}

func (r *appResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importByID(ctx, req, resp)
}
