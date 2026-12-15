package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"
)

// planEmpty fails the test unless planning `cfg` against the current state proposes nothing.
func (h *harness) planEmpty(name, typ string, cfg map[string]any) {
	h.t.Helper()
	state := h.states[name]
	planned, replace, msg := h.plan(typ, state, object(h.schemas[typ], cfg))
	if msg != "" || replace || !planned.Equal(state) {
		h.t.Fatalf("%s: plan is not empty (replace %v, %s): %s", name, replace, msg, differences(state, planned))
	}
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", what, got, want)
	}
}

// scenario manages organizations, projects and apps through their whole life
// against the API at endpoint: create, update in place, replace, drift, import
// and destroy.
func scenario(t *testing.T, endpoint, token string) {
	h := newHarness(t)
	if msg := h.configure(map[string]any{"url": endpoint, "token": token}); msg != "" {
		t.Fatal(msg)
	}
	client, err := NewClient(Settings{URL: endpoint, Token: token, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	slug := fmt.Sprintf("tf%d", time.Now().UnixNano())
	// If an assertion stops the scenario, remove what it made on the server: apps, projects, child orgs, then orgs.
	t.Cleanup(func() { cleanUp(ctx, client, h) })

	// Organizations: create, rename in place, a child under a parent, replace on slug change.
	h.apply("org", "oauthz_org", map[string]any{"slug": slug, "name": "Acme"})
	orgID := h.str("org", "id")
	eq(t, "parent_id", h.get("org", "parent_id"), nil)
	eq(t, "replaced", h.apply("org", "oauthz_org", map[string]any{"slug": slug, "name": "Acme Inc"}), false)
	eq(t, "org id", h.str("org", "id"), orgID)
	eq(t, "name", h.str("org", "name"), "Acme Inc")
	h.apply("child", "oauthz_org", map[string]any{"slug": slug + "-eu", "name": "Acme EU", "parent_id": orgID})
	eq(t, "child parent", h.str("child", "parent_id"), orgID)
	eq(t, "replaced", h.apply("child", "oauthz_org", map[string]any{"slug": slug + "-europe", "name": "Acme EU", "parent_id": orgID}), true)

	// Projects: create, rename, replace on slug change.
	h.apply("project", "oauthz_project", map[string]any{"org_id": orgID, "slug": "shop", "name": "Shop"})
	projectID := h.str("project", "id")
	eq(t, "replaced", h.apply("project", "oauthz_project", map[string]any{"org_id": orgID, "slug": "shop", "name": "Webshop"}), false)
	eq(t, "replaced", h.apply("project", "oauthz_project", map[string]any{"org_id": orgID, "slug": "store", "name": "Webshop"}), true)
	projectID, oldProject := h.str("project", "id"), projectID
	if projectID == oldProject {
		t.Fatal("replacing the project kept its id")
	}

	// A minimal single-page app: the server picks its grant types; it has no secret.
	spa := map[string]any{"project_id": projectID, "name": "Storefront", "app_type": "spa", "redirect_uris": []string{"https://shop.example/cb"}}
	h.apply("spa", "oauthz_app", spa)
	eq(t, "grant_types", h.get("spa", "grant_types"), []string{"authorization_code", "refresh_token"})
	eq(t, "confidential", h.get("spa", "confidential"), false)
	eq(t, "client_secret", h.get("spa", "client_secret"), nil)
	eq(t, "client_id", h.str("spa", "client_id"), h.str("spa", "id"))
	for _, unset := range []string{"description", "post_logout_redirect_uris", "allowed_scopes", "require_consent", "backchannel_logout_uri", "jwks"} {
		eq(t, unset, h.get("spa", unset), nil)
	}

	// A confidential app with every argument; its secret is kept from the create.
	full := map[string]any{
		"project_id":                    projectID,
		"name":                          "Back office",
		"app_type":                      "web",
		"description":                   "Staff tools",
		"redirect_uris":                 []string{"https://office.example/cb", "https://office.example/cb2"},
		"post_logout_redirect_uris":     []string{"https://office.example/bye"},
		"allowed_scopes":                []string{"orders:read"},
		"grant_types":                   []string{"authorization_code", "urn:openid:params:grant-type:ciba"},
		"allowed_orgs":                  []string{orgID},
		"require_consent":               true,
		"require_dpop":                  false,
		"require_par":                   true,
		"require_signed_request_object": false,
		"backchannel_logout_uri":        "https://office.example/logout/back",
		"frontchannel_logout_uri":       "https://office.example/logout/front",
		"resource_uri":                  "https://api.office.example",
		"token_endpoint_auth_method":    "tls_client_auth",
		"tls_client_auth_san_dns":       "office.example",
		"tls_client_certificate_bound_access_tokens": true,
		"backchannel_token_delivery_mode":            "ping",
		"backchannel_client_notification_endpoint":   "https://office.example/ciba",
		"backchannel_user_notification":              "sms",
	}
	h.apply("web", "oauthz_app", full)
	secret := h.get("web", "client_secret")
	if s, _ := secret.(string); s == "" {
		t.Fatalf("a confidential app has no client_secret: %v", secret)
	}
	eq(t, "confidential", h.get("web", "confidential"), true)
	eq(t, "require_par", h.get("web", "require_par"), true)
	eq(t, "require_dpop", h.get("web", "require_dpop"), false)
	eq(t, "tls_client_auth_san_dns", h.get("web", "tls_client_auth_san_dns"), "office.example")
	eq(t, "tls_client_certificate_bound_access_tokens", h.get("web", "tls_client_certificate_bound_access_tokens"), true)
	eq(t, "backchannel_token_delivery_mode", h.get("web", "backchannel_token_delivery_mode"), "ping")
	eq(t, "backchannel_client_notification_endpoint", h.get("web", "backchannel_client_notification_endpoint"), "https://office.example/ciba")
	eq(t, "backchannel_user_notification", h.get("web", "backchannel_user_notification"), "sms")

	// Update in place: change some, empty the lists, clear the strings, turn flags off.
	changed := map[string]any{
		"project_id": projectID, "name": "Back office 2", "app_type": "web",
		"redirect_uris": []string{"https://office.example/cb"}, "post_logout_redirect_uris": []string{}, "allowed_scopes": []string{},
		"grant_types": []string{"authorization_code", "refresh_token"}, "allowed_orgs": []string{},
		"require_consent": false, "require_par": false, "description": "",
	}
	eq(t, "replaced", h.apply("web", "oauthz_app", changed), false)
	// Compared without printing: a live server's secret must not reach the test log.
	if h.get("web", "client_secret") != secret {
		t.Fatal("client_secret changed after an update")
	}
	eq(t, "post_logout_redirect_uris", h.get("web", "post_logout_redirect_uris"), []string{})
	eq(t, "backchannel_logout_uri", h.get("web", "backchannel_logout_uri"), nil)
	eq(t, "description", h.get("web", "description"), "")
	eq(t, "backchannel_token_delivery_mode cleared", h.get("web", "backchannel_token_delivery_mode"), nil)
	eq(t, "backchannel_user_notification back to its default", h.get("web", "backchannel_user_notification"), "email")
	var got appJSON
	if err := client.Do(ctx, http.MethodGet, "/api/v1/apps/"+h.str("web", "id"), nil, &got); err != nil {
		t.Fatal(err)
	}
	eq(t, "server name", got.Name, "Back office 2")
	eq(t, "server backchannel_logout_uri", got.BackchannelLogoutURI, (*string)(nil))
	eq(t, "server require_par", got.RequirePAR != nil && *got.RequirePAR, false)
	eq(t, "server allowed_scopes", len(got.AllowedScopes), 0)

	// Leaving optional arguments out entirely keeps the plan empty.
	bare := map[string]any{"project_id": projectID, "name": "Back office 2", "app_type": "web", "redirect_uris": []string{"https://office.example/cb"}}
	h.apply("web", "oauthz_app", bare)
	eq(t, "grant_types kept", h.get("web", "grant_types"), []string{"authorization_code", "refresh_token"})

	// Import: everything but the once-only secret is read back.
	if msg := h.importState("imported", "oauthz_app", h.str("web", "id")); msg != "" {
		t.Fatal(msg)
	}
	eq(t, "imported secret", h.get("imported", "client_secret"), nil)
	h.planEmpty("imported", "oauthz_app", map[string]any{
		"project_id": projectID, "name": "Back office 2", "app_type": "web", "redirect_uris": []string{"https://office.example/cb"},
		"grant_types": []string{"authorization_code", "refresh_token"},
	})
	delete(h.states, "imported")
	if msg := h.importState("ghost", "oauthz_app", "not-an-id"); msg == "" {
		t.Fatal("importing a malformed id succeeded")
	}

	// Changing the type replaces the app.
	eq(t, "replaced", h.apply("spa", "oauthz_app", map[string]any{"project_id": projectID, "name": "Storefront", "app_type": "native", "redirect_uris": []string{"https://shop.example/cb"}}), true)

	// Drift: an app deleted outside Terraform leaves the state, and apply makes it again.
	if err := client.Do(ctx, http.MethodDelete, "/api/v1/apps/"+h.str("spa", "id"), nil, nil); err != nil {
		t.Fatal(err)
	}
	deleted := h.str("spa", "id")
	if h.refresh("spa", "oauthz_app") {
		t.Fatal("a deleted app is still in the state")
	}
	eq(t, "import of a deleted app", h.importState("ghost", "oauthz_app", deleted), "imported object does not exist")
	h.apply("spa", "oauthz_app", spa)

	// Destroy everything, children first.
	for _, r := range [][2]string{{"spa", "oauthz_app"}, {"web", "oauthz_app"}, {"project", "oauthz_project"}, {"child", "oauthz_org"}, {"org", "oauthz_org"}} {
		id := h.str(r[0], "id")
		if msg := h.destroy(r[0], r[1]); msg != "" {
			t.Fatalf("destroy %s: %s", r[0], msg)
		}
		path := map[string]string{"oauthz_app": "/api/v1/apps/", "oauthz_project": "/api/v1/projects/", "oauthz_org": "/api/v1/orgs/"}[r[1]]
		if err := client.Do(ctx, http.MethodGet, path+id, nil, nil); !IsNotFound(err) {
			t.Fatalf("%s still exists after destroy: %v", r[0], err)
		}
	}
}

func TestScenarioAgainstFakeAPI(t *testing.T) {
	f, srv := newFake(t)
	scenario(t, srv.URL, f.token)
}

// TestScenarioAgainstServer runs the scenario against a running oauthz server
// when OAUTHZ_TF_URL and OAUTHZ_TF_TOKEN (a super admin's token) are set,
// as the browser-test job does; without them it checks nothing.
func TestScenarioAgainstServer(t *testing.T) {
	endpoint, token := os.Getenv("OAUTHZ_TF_URL"), os.Getenv("OAUTHZ_TF_TOKEN")
	if endpoint == "" || token == "" {
		t.Log("OAUTHZ_TF_URL and OAUTHZ_TF_TOKEN are not set: nothing to check")
		return
	}
	scenario(t, endpoint, token)
}

// cleanUp deletes every resource still in the harness's state, children
// first, carrying on past failures (an object already gone is fine).
func cleanUp(ctx context.Context, client *Client, h *harness) {
	paths := map[string]string{"oauthz_app": "/api/v1/apps/", "oauthz_project": "/api/v1/projects/", "oauthz_org": "/api/v1/orgs/"}
	rank := func(name string) int {
		switch typ := h.types[name]; {
		case typ == "oauthz_app":
			return 0
		case typ == "oauthz_project":
			return 1
		case h.get(name, "parent_id") != nil:
			return 2
		default:
			return 3
		}
	}
	names := make([]string, 0, len(h.states))
	for name := range h.states {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return rank(names[i]) < rank(names[j]) })
	for _, name := range names {
		if err := client.Do(ctx, http.MethodDelete, paths[h.types[name]]+esc(h.str(name, "id")), nil, nil); err != nil && !IsNotFound(err) {
			h.t.Logf("cleaning up %s: %v", name, err)
		}
	}
}
