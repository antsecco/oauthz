// Package provider is the oauthz Terraform provider: organizations, projects
// and apps of one tenant, managed through its management API.
package provider

import (
	"context"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type oauthzProvider struct {
	version string
}

type providerModel struct {
	URL       types.String `tfsdk:"url"`
	Token     types.String `tfsdk:"token"`
	TokenFile types.String `tfsdk:"token_file"`
	CAFile    types.String `tfsdk:"ca_file"`
	CertFile  types.String `tfsdk:"cert_file"`
	KeyFile   types.String `tfsdk:"key_file"`
}

// New returns the provider factory for `version`.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &oauthzProvider{version: version} }
}

func (p *oauthzProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "oauthz"
	resp.Version = p.version
}

func (p *oauthzProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	opt := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Description: desc, Optional: true}
	}
	resp.Schema = schema.Schema{
		Description: "Manages one oauthz tenant's organizations, projects and apps through its management API. " +
			"Every argument can come from the environment variable the oauthz CLI reads.",
		Attributes: map[string]schema.Attribute{
			"url": opt("The tenant's URL, e.g. https://acme.auth.example.com (OAUTHZ_URL). Plain http is accepted only to this machine."),
			"token": schema.StringAttribute{
				Description: "A personal or service-account access token (oaz_pat_…), or an OAuth access token with the oauthz:api scope (OAUTHZ_TOKEN).",
				Optional:    true,
				Sensitive:   true,
			},
			"token_file": opt("A file holding the token, used when token is not set (OAUTHZ_TOKEN_FILE, which wins over OAUTHZ_TOKEN)."),
			"ca_file":    opt("The server's CA certificate (PEM), when it is not publicly trusted (OAUTHZ_CA_FILE)."),
			"cert_file":  opt("A client certificate (PEM) for servers that require mutual TLS, the server's default (OAUTHZ_CERT_FILE)."),
			"key_file":   opt("The client certificate's private key (PEM) (OAUTHZ_KEY_FILE)."),
		},
	}
}

// setting is the configured value, else the environment variable's.
func setting(v types.String, env string) string {
	if s := v.ValueString(); s != "" {
		return s
	}
	return os.Getenv(env)
}

func (p *oauthzProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for _, v := range []types.String{cfg.URL, cfg.Token, cfg.TokenFile, cfg.CAFile, cfg.CertFile, cfg.KeyFile} {
		if v.IsUnknown() {
			// Known only after apply (e.g. from another resource): configure on a later pass.
			return
		}
	}
	token := cfg.Token.ValueString()
	if token == "" {
		if file := setting(cfg.TokenFile, "OAUTHZ_TOKEN_FILE"); file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				resp.Diagnostics.AddError("oauthz provider configuration", "cannot read the token file: "+err.Error())
				return
			}
			token = strings.TrimSpace(string(b))
		} else {
			token = os.Getenv("OAUTHZ_TOKEN")
		}
	}
	client, err := NewClient(Settings{
		URL:      setting(cfg.URL, "OAUTHZ_URL"),
		Token:    token,
		CAFile:   setting(cfg.CAFile, "OAUTHZ_CA_FILE"),
		CertFile: setting(cfg.CertFile, "OAUTHZ_CERT_FILE"),
		KeyFile:  setting(cfg.KeyFile, "OAUTHZ_KEY_FILE"),
		Version:  p.version,
	})
	if err != nil {
		resp.Diagnostics.AddError("oauthz provider configuration", err.Error())
		return
	}
	resp.ResourceData = client
	resp.DataSourceData = client
}

func (p *oauthzProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newOrgResource, newProjectResource, newAppResource}
}

func (p *oauthzProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}
