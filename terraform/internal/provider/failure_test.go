package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func configured(t *testing.T) (*harness, *fakeAPI) {
	f, srv := newFake(t)
	h := newHarness(t)
	if msg := h.configure(map[string]any{"url": srv.URL, "token": f.token}); msg != "" {
		t.Fatal(msg)
	}
	return h, f
}

func contains(t *testing.T, what, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("%s: %q does not contain %q", what, got, want)
	}
}

func TestAPIFailuresAreReported(t *testing.T) {
	h, f := configured(t)
	org := map[string]any{"slug": "acme", "name": "Acme"}

	f.fail["POST /api/v1/orgs"] = 500
	_, msg := h.tryApply("org", "oauthz_org", org)
	contains(t, "org create", msg, "Creating the organization: oauthz API: 500 injected: injected failure")
	h.apply("org", "oauthz_org", org)
	orgID := h.str("org", "id")
	f.fail["PATCH /api/v1/orgs/"+orgID] = 500
	_, msg = h.tryApply("org", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme 2"})
	contains(t, "org update", msg, "Updating the organization")

	project := map[string]any{"org_id": orgID, "slug": "shop", "name": "Shop"}
	f.fail["POST /api/v1/projects"] = 500
	_, msg = h.tryApply("project", "oauthz_project", project)
	contains(t, "project create", msg, "Creating the project")
	h.apply("project", "oauthz_project", project)
	projectID := h.str("project", "id")
	f.fail["PATCH /api/v1/projects/"+projectID] = 500
	_, msg = h.tryApply("project", "oauthz_project", map[string]any{"org_id": orgID, "slug": "shop", "name": "Shop 2"})
	contains(t, "project update", msg, "Updating the project")

	app := map[string]any{"project_id": projectID, "name": "Shop", "app_type": "service"}
	f.fail["POST /api/v1/projects/"+projectID+"/apps"] = 500
	_, msg = h.tryApply("app", "oauthz_app", app)
	contains(t, "app create", msg, "Creating the app")
	h.apply("app", "oauthz_app", app)
	appID := h.str("app", "id")
	eq(t, "service grants", h.get("app", "grant_types"), []string{"client_credentials"})
	f.fail["PATCH /api/v1/apps/"+appID] = 500
	_, msg = h.tryApply("app", "oauthz_app", map[string]any{"project_id": projectID, "name": "Shop 2", "app_type": "service"})
	contains(t, "app update", msg, "Updating the app")

	// A failed read is an error, not a disappearance.
	for name, path := range map[string]string{"org": "/api/v1/orgs/" + orgID, "project": "/api/v1/projects/" + projectID, "app": "/api/v1/apps/" + appID} {
		f.fail["GET "+path] = 503
		typ := map[string]string{"org": "oauthz_org", "project": "oauthz_project", "app": "oauthz_app"}[name]
		resp := h.read(typ, h.states[name])
		contains(t, name+" read", resp, "503")
	}

	// A failed delete is an error; one already gone is fine.
	for _, r := range [][3]string{{"app", "oauthz_app", "/api/v1/apps/" + appID}, {"project", "oauthz_project", "/api/v1/projects/" + projectID}, {"org", "oauthz_org", "/api/v1/orgs/" + orgID}} {
		f.fail["DELETE "+r[2]] = 500
		contains(t, r[0]+" delete", h.destroy(r[0], r[1]), "Deleting the")
		// A 404 that is not the API's (a proxy's, for a route it does not know) is an error: the object may still be there.
		f.odd["DELETE "+r[2]] = "proxy404"
		contains(t, r[0]+" delete behind a proxy", h.destroy(r[0], r[1]), "Deleting the")
		f.fail["DELETE "+r[2]] = 404
		if msg := h.destroy(r[0], r[1]); msg != "" {
			t.Fatalf("deleting a missing %s: %s", r[0], msg)
		}
	}
}

// A refresh keeps the state unless the API itself says the object is gone.
func TestReadKeepsStateOnOddAnswers(t *testing.T) {
	f, srv := newFake(t)
	h := newHarness(t)
	if msg := h.configure(map[string]any{"url": srv.URL, "token": f.token}); msg != "" {
		t.Fatal(msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme"})
	h.apply("project", "oauthz_project", map[string]any{"org_id": h.str("org", "id"), "slug": "shop", "name": "Shop"})
	h.apply("app", "oauthz_app", map[string]any{"project_id": h.str("project", "id"), "name": "Shop", "app_type": "service"})
	for name, path := range map[string]string{"org": "/api/v1/orgs/", "project": "/api/v1/projects/", "app": "/api/v1/apps/"} {
		key := "GET " + path + h.str(name, "id")
		for kind, want := range map[string]string{"proxy404": "404 Not Found", "empty": "is empty", "other": `answered with object "other_1"`} {
			f.odd[key] = kind
			contains(t, name+" "+kind, h.read(h.types[name], h.states[name]), want)
		}
	}
}

// grant_types = [] is kept as an empty list, not replaced by the type's defaults.
func TestEmptyGrantTypes(t *testing.T) {
	f, srv := newFake(t)
	h := newHarness(t)
	if msg := h.configure(map[string]any{"url": srv.URL, "token": f.token}); msg != "" {
		t.Fatal(msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme"})
	h.apply("project", "oauthz_project", map[string]any{"org_id": h.str("org", "id"), "slug": "shop", "name": "Shop"})
	h.apply("app", "oauthz_app", map[string]any{"project_id": h.str("project", "id"), "name": "Svc", "app_type": "service", "grant_types": []string{}})
	eq(t, "grant_types", h.get("app", "grant_types"), []string{})
}

// read is ReadResource's errors for state.
func (h *harness) read(typ string, state tftypes.Value) string {
	h.t.Helper()
	t := h.schemas[typ]
	resp, err := h.srv.ReadResource(h.ctx, &tfprotov6.ReadResourceRequest{TypeName: typ, CurrentState: dyn(t, state)})
	if err != nil {
		h.t.Fatal(err)
	}
	return problems(resp.Diagnostics)
}

func TestImportOrgAndProject(t *testing.T) {
	h, _ := configured(t)
	h.apply("parent", "oauthz_org", map[string]any{"slug": "p", "name": "Parent"})
	h.apply("org", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme", "parent_id": h.str("parent", "id")})
	h.apply("project", "oauthz_project", map[string]any{"org_id": h.str("org", "id"), "slug": "shop", "name": "Shop"})
	if msg := h.importState("org2", "oauthz_org", h.str("org", "id")); msg != "" {
		t.Fatal(msg)
	}
	h.planEmpty("org2", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme", "parent_id": h.str("parent", "id")})
	if msg := h.importState("project2", "oauthz_project", h.str("project", "id")); msg != "" {
		t.Fatal(msg)
	}
	h.planEmpty("project2", "oauthz_project", map[string]any{"org_id": h.str("org", "id"), "slug": "shop", "name": "Shop"})
	eq(t, "missing org", h.importState("x", "oauthz_org", "org_404"), "imported object does not exist")
	eq(t, "missing project", h.importState("x", "oauthz_project", "prj_404"), "imported object does not exist")
}

func TestAppJWKS(t *testing.T) {
	h, f := configured(t)
	h.apply("org", "oauthz_org", map[string]any{"slug": "acme", "name": "Acme"})
	h.apply("project", "oauthz_project", map[string]any{"org_id": h.str("org", "id"), "slug": "shop", "name": "Shop"})
	base := map[string]any{"project_id": h.str("project", "id"), "name": "Shop", "app_type": "web", "redirect_uris": []string{"https://shop.example/cb"}, "token_endpoint_auth_method": "private_key_jwt"}
	with := func(jwks any) map[string]any {
		m := map[string]any{"jwks": jwks}
		for k, v := range base {
			m[k] = v
		}
		return m
	}
	// Written with spacing and key order the API does not keep: the configured text stays.
	keys := `{ "keys": [ { "kty": "AKP", "alg": "ML-DSA-65", "pub": "abc" } ] }`
	h.apply("app", "oauthz_app", with(keys))
	eq(t, "jwks", h.get("app", "jwks"), keys)
	appID := h.str("app", "id")
	other := `{"keys":[{"alg":"ML-DSA-87","kty":"AKP","pub":"def"}]}`
	h.apply("app", "oauthz_app", with(other))
	eq(t, "jwks", h.get("app", "jwks"), other)
	// Import reads the API's encoding.
	if msg := h.importState("imported", "oauthz_app", appID); msg != "" {
		t.Fatal(msg)
	}
	contains(t, "imported jwks", h.str("imported", "jwks"), `"ML-DSA-87"`)
	// Removing it clears it on the server.
	h.apply("app", "oauthz_app", base)
	eq(t, "jwks", h.get("app", "jwks"), nil)
	if f.apps[appID]["jwks"] != nil {
		t.Fatalf("server jwks = %v", f.apps[appID]["jwks"])
	}
	// Text that is not JSON is refused before any call, on create and on update.
	_, msg := h.tryApply("app", "oauthz_app", with("{not json"))
	contains(t, "update", msg, "Invalid jwks: jwks is not JSON")
	_, msg = h.tryApply("app2", "oauthz_app", with("{not json"))
	contains(t, "create", msg, "Invalid jwks: jwks is not JSON")
	_, msg = h.tryApply("app2", "oauthz_app", with(`{"keys":[]} {}`))
	contains(t, "two values", msg, "jwks is not JSON: more than one JSON value")
	// The JSON null (or anything but an object) is refused: leaving jwks out is how it is cleared.
	for _, v := range []string{"null", "[]", `"keys"`} {
		_, msg = h.tryApply("app2", "oauthz_app", with(v))
		contains(t, v, msg, "jwks must be a JSON object (a JWK Set), not "+v)
	}
	// Large integers are sent and compared as written, not rounded through float64.
	big := `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"abc","n":9007199254740993}]}`
	h.apply("app", "oauthz_app", with(big))
	contains(t, "server jwks", fmt.Sprint(f.apps[appID]["jwks"]), "9007199254740993")
	eq(t, "rounded jwks differs", jwks(types.StringValue(big), []byte(`{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"abc","n":9007199254740992}]}`)).ValueString(), `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"abc","n":9007199254740992}]}`)
}

func TestProviderConfiguration(t *testing.T) {
	f, srv := newFake(t)
	h := newHarness(t)
	for _, k := range []string{"OAUTHZ_URL", "OAUTHZ_TOKEN", "OAUTHZ_TOKEN_FILE", "OAUTHZ_CA_FILE", "OAUTHZ_CERT_FILE", "OAUTHZ_KEY_FILE"} {
		t.Setenv(k, "")
	}
	contains(t, "nothing set", h.configure(map[string]any{}), `url must be the tenant's https URL, such as https://acme.auth.example.com, not ""`)
	contains(t, "no token", h.configure(map[string]any{"url": srv.URL}), "no token: set token or token_file (or OAUTHZ_TOKEN_FILE or OAUTHZ_TOKEN)")
	contains(t, "bad scheme", h.configure(map[string]any{"url": "ftp://x", "token": "t"}), `not "ftp://x"`)
	for _, u := range []string{srv.URL + "/?region=us", srv.URL + "/#frag", srv.URL + "?", srv.URL + "#"} {
		contains(t, u, h.configure(map[string]any{"url": u, "token": "t"}), "url must not have a query or a fragment")
	}
	contains(t, "missing token file", h.configure(map[string]any{"url": srv.URL, "token_file": t.TempDir() + "/none"}), "cannot read the token file")

	// Everything from the environment, the token file winning over the token.
	file := t.TempDir() + "/token"
	if err := os.WriteFile(file, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OAUTHZ_URL", srv.URL)
	t.Setenv("OAUTHZ_TOKEN", "wrong")
	t.Setenv("OAUTHZ_TOKEN_FILE", file)
	if msg := h.configure(map[string]any{}); msg != "" {
		t.Fatalf("from the environment: %s", msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "env", "name": "From env"})

	// The token argument wins over everything; the token from the environment works alone.
	t.Setenv("OAUTHZ_TOKEN_FILE", "")
	t.Setenv("OAUTHZ_TOKEN", f.token)
	if msg := h.configure(map[string]any{"token_file": t.TempDir() + "/ignored", "token": f.token}); msg != "" {
		t.Fatal(msg)
	}
	if msg := h.configure(map[string]any{}); msg != "" {
		t.Fatal(msg)
	}
	h.apply("org", "oauthz_org", map[string]any{"slug": "env", "name": "From env 2"})
	if msg := h.configure(map[string]any{"token_file": file}); msg != "" {
		t.Fatal(msg)
	}

	// Not known until apply: resources cannot be changed yet, and say why.
	later := newHarness(t)
	if msg := later.configure(map[string]any{"url": unknown{}, "token": "t"}); msg != "" {
		t.Fatal(msg)
	}
	_, msg := later.tryApply("org", "oauthz_org", map[string]any{"slug": "x", "name": "X"})
	contains(t, "unconfigured", msg, "oauthz provider not configured")
}

// Errors the protocol never produces, reached by calling the methods directly.
func TestUnreachableThroughTheProtocol(t *testing.T) {
	ctx := context.Background()
	p := New("test")().(*oauthzProvider)
	var md provider.MetadataResponse
	p.Metadata(ctx, provider.MetadataRequest{}, &md)
	eq(t, "type name", md.TypeName, "oauthz")
	eq(t, "data sources", len(p.DataSources(ctx)), 0)

	// A config that does not match the schema.
	wrong := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"other": tftypes.Number}}
	bad := tftypes.NewValue(wrong, map[string]tftypes.Value{"other": tftypes.NewValue(tftypes.Number, 1)})
	var schema provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &schema)
	var cr provider.ConfigureResponse
	p.Configure(ctx, provider.ConfigureRequest{Config: tfsdk.Config{Schema: schema.Schema, Raw: bad}}, &cr)
	if !cr.Diagnostics.HasError() {
		t.Fatal("a mismatched config was accepted")
	}

	var rc resource.ConfigureResponse
	(&base{}).Configure(ctx, resource.ConfigureRequest{ProviderData: "not a client"}, &rc)
	contains(t, "provider data", rc.Diagnostics.Errors()[0].Detail(), "expected *provider.Client, got string")
}

func TestClient(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{"::", "https://", "mailto:a@b"} {
		if _, err := NewClient(Settings{URL: bad, Token: "t"}); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
	c, err := NewClient(Settings{URL: "https://auth.example.com/", Token: "tok", Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		eq(t, "url", r.URL.String(), "https://auth.example.com/api/v1/x")
		eq(t, "agent", r.Header.Get("User-Agent"), "terraform-provider-oauthz/1.2.3")
		return nil, errors.New("connection refused")
	})
	contains(t, "transport", c.Do(ctx, "GET", "/api/v1/x", nil, nil).Error(), "connection refused")
	contains(t, "transport", c.Do(ctx, "GET", "/api/v1/x", nil, nil).Error(), "calling GET /api/v1/x: ")
	contains(t, "encode", c.Do(ctx, "POST", "/api/v1/x", math.Inf(1), nil).Error(), "encoding the request")
	contains(t, "build", c.Do(ctx, "BAD METHOD", "/api/v1/x", nil, nil).Error(), "building the request")

	answer := func(status int, body string, readErr error) *Client {
		return &Client{base: "https://auth.example.com", token: "t", http: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			var b io.ReadCloser = io.NopCloser(strings.NewReader(body))
			if readErr != nil {
				b = io.NopCloser(failingReader{readErr})
			}
			return &http.Response{StatusCode: status, Body: b, Header: http.Header{}}, nil
		})}}
	}
	contains(t, "read", answer(200, "", errors.New("reset")).Do(ctx, "GET", "/x", nil, nil).Error(), "reading the answer to GET /x: reset")
	var out map[string]any
	contains(t, "decode", answer(200, "{", nil).Do(ctx, "GET", "/x", nil, &out).Error(), "decoding the answer")
	if err := answer(204, "", nil).Do(ctx, "DELETE", "/x", nil, nil); err != nil {
		t.Fatal(err)
	}
	contains(t, "empty", answer(200, "", nil).Do(ctx, "GET", "/x", nil, &out).Error(), "the answer to GET /x is empty")
	if err := answer(200, `{"a":1}`, nil).Do(ctx, "GET", "/x", nil, nil); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{403, `{"type":"https://oauthz.dev/errors/forbidden","detail":"not yours"}`, "403 forbidden: not yours"},
		{409, `{"title":"Conflict"}`, "409 Conflict: Conflict"},
		{500, `{}`, "500 Internal Server Error: {}"},
		{502, "<html>bad gateway</html>\n", "502 Bad Gateway: <html>bad gateway</html>"},
		{308, "", "308 redirect: redirected to ; the provider does not follow redirects, so the token is not sent there: check that url is the tenant's URL"},
		{404, "<html>404</html>", "404 Not Found: <html>404</html>"},
	} {
		err := answer(c.status, c.body, nil).Do(ctx, "GET", "/x", nil, nil)
		eq(t, "problem", err.Error(), "oauthz API: "+c.want)
		eq(t, "not found", IsNotFound(err), false)
	}
	eq(t, "not found", IsNotFound(answer(404, `{"type":"https://oauthz.dev/problems/not_found","status":404}`, nil).Do(ctx, "GET", "/x", nil, nil)), true)
	eq(t, "plain error", IsNotFound(errors.New("x")), false)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestValueHelpers(t *testing.T) {
	s := func(v string) *string { return &v }
	b := func(v bool) *bool { return &v }
	unknownStr, unknownBool := types.StringUnknown(), types.BoolUnknown()

	eq(t, "unset stays null", str(types.StringNull(), nil), types.StringNull())
	eq(t, "empty stays empty", str(types.StringValue(""), nil), types.StringValue(""))
	eq(t, "empty answer, unset", str(types.StringNull(), s("")), types.StringNull())
	eq(t, "cleared elsewhere", str(types.StringValue("x"), nil), types.StringNull())
	eq(t, "unknown, null answer", str(unknownStr, nil), types.StringNull())
	eq(t, "unknown, empty answer", str(unknownStr, s("")), types.StringValue(""))
	eq(t, "value", str(types.StringNull(), s("v")), types.StringValue("v"))

	eq(t, "unset flag", boolean(types.BoolNull(), nil), types.BoolNull())
	eq(t, "false flag, null answer", boolean(types.BoolValue(false), nil), types.BoolValue(false))
	eq(t, "unset flag, false answer", boolean(types.BoolNull(), b(false)), types.BoolNull())
	eq(t, "turned off elsewhere", boolean(types.BoolValue(true), nil), types.BoolValue(false))
	eq(t, "unknown flag", boolean(unknownBool, nil), types.BoolValue(false))
	eq(t, "on", boolean(types.BoolNull(), b(true)), types.BoolValue(true))

	eq(t, "no jwks", jwks(types.StringNull(), nil), types.StringNull())
	eq(t, "null jwks", jwks(types.StringNull(), []byte("null")), types.StringNull())
	eq(t, "unknown, no jwks", jwks(unknownStr, nil), types.StringNull())
	eq(t, "removed elsewhere", jwks(types.StringValue(`{"keys":[]}`), nil), types.StringNull())
	eq(t, "unknown, jwks", jwks(unknownStr, []byte(`{"keys":[]}`)), types.StringValue(`{"keys":[]}`))
	eq(t, "same meaning", jwks(types.StringValue(`{ "keys" : [] }`), []byte(`{"keys":[]}`)), types.StringValue(`{ "keys" : [] }`))
	eq(t, "prior not JSON", jwks(types.StringValue(`{`), []byte(`{"keys":[]}`)), types.StringValue(`{"keys":[]}`))

	eq(t, "values of null", values(types.ListNull(types.StringType)), []string(nil))
	eq(t, "values of unknown", values(types.ListUnknown(types.StringType)), []string(nil))
	eq(t, "nullable unknown", nullable(unknownStr), nil)
}

// Every resource method stops, with an error, when the provider has no client yet.
func TestResourcesNeedAConfiguredProvider(t *testing.T) {
	ctx := context.Background()
	for _, newR := range []func() resource.Resource{newOrgResource, newProjectResource, newAppResource} {
		r := newR()
		var sr resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sr)
		null := tftypes.NewValue(sr.Schema.Type().TerraformType(ctx), nil)
		var md resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "oauthz"}, &md)
		plan := tfsdk.Plan{Schema: sr.Schema, Raw: null}
		state := tfsdk.State{Schema: sr.Schema, Raw: null}
		calls := map[string]func() bool{
			"create": func() bool {
				var resp resource.CreateResponse
				r.Create(ctx, resource.CreateRequest{Plan: plan}, &resp)
				return resp.Diagnostics.HasError()
			},
			"read": func() bool {
				var resp resource.ReadResponse
				r.Read(ctx, resource.ReadRequest{State: state}, &resp)
				return resp.Diagnostics.HasError()
			},
			"update": func() bool {
				var resp resource.UpdateResponse
				r.Update(ctx, resource.UpdateRequest{Plan: plan}, &resp)
				return resp.Diagnostics.HasError()
			},
			"delete": func() bool {
				var resp resource.DeleteResponse
				r.Delete(ctx, resource.DeleteRequest{State: state}, &resp)
				return resp.Diagnostics.HasError()
			},
		}
		for name, call := range calls {
			if !call() {
				t.Fatalf("%s %s without a client succeeded", md.TypeName, name)
			}
		}
	}
}
