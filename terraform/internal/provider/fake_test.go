package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeAPI is an in-memory stand-in for the management API's org, project and
// app endpoints. It answers the way the server does where that matters to the
// provider: unset lists and strings come back null, flags stay null until set,
// grant types default by app type, a confidential app's secret is shown once,
// and errors are RFC 9457 problems.
type fakeAPI struct {
	t        *testing.T
	mu       sync.Mutex
	next     int
	orgs     map[string]map[string]any
	projects map[string]map[string]any
	apps     map[string]map[string]any
	// fail answers "METHOD /path" with this status (once each); a 404 is the API's not_found problem.
	fail map[string]int
	// odd answers "METHOD /path" (once each) as something other than the API would:
	// "proxy404" a proxy's HTML 404, "empty" a 200 with no body, "other" another object.
	odd map[string]string
	// token is the bearer token every request must carry.
	token string
	seen  []string
}

func newFake(t *testing.T) (*fakeAPI, *httptest.Server) {
	f := &fakeAPI{t: t, orgs: map[string]map[string]any{}, projects: map[string]map[string]any{}, apps: map[string]map[string]any{}, fail: map[string]int{}, odd: map[string]string{}, token: "oaz_pat_test"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	// The developer's own settings must not reach the provider under test.
	for _, k := range []string{"OAUTHZ_URL", "OAUTHZ_TOKEN", "OAUTHZ_TOKEN_FILE", "OAUTHZ_CA_FILE", "OAUTHZ_CERT_FILE", "OAUTHZ_KEY_FILE"} {
		t.Setenv(k, "")
	}
	return f, srv
}

func (f *fakeAPI) id(prefix string) string {
	f.next++
	return fmt.Sprintf("%s_%d", prefix, f.next)
}

func problemJSON(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://oauthz.dev/errors/" + code, "title": http.StatusText(status), "status": status, "detail": detail})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.Method + " " + r.URL.Path
	f.seen = append(f.seen, key)
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		problemJSON(w, 401, "unauthorized", "missing or invalid token")
		return
	}
	if status, ok := f.fail[key]; ok {
		delete(f.fail, key)
		code := "injected"
		if status == 404 {
			code = "not_found"
		}
		problemJSON(w, status, code, "injected failure")
		return
	}
	if kind, ok := f.odd[key]; ok {
		delete(f.odd, key)
		switch kind {
		case "proxy404":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			_, _ = w.Write([]byte("<html>404 Not Found</html>"))
		case "empty":
			w.WriteHeader(200)
		default:
			reply(w, 200, map[string]any{"id": "other_1"})
		}
		return
	}
	var body map[string]any
	if r.Body != nil && r.ContentLength != 0 {
		// Numbers kept exact, as serde_json keeps integers.
		d := json.NewDecoder(r.Body)
		d.UseNumber()
		if err := d.Decode(&body); err != nil {
			problemJSON(w, 400, "bad_request", err.Error())
			return
		}
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	switch {
	case key == "POST /api/v1/orgs":
		f.createOrg(w, body)
	case parts[0] == "orgs" && len(parts) == 2:
		f.one(w, r, f.orgs, parts[1], body, []string{"name"})
	case key == "POST /api/v1/projects":
		f.createProject(w, body)
	case parts[0] == "projects" && len(parts) == 2:
		f.one(w, r, f.projects, parts[1], body, []string{"name"})
	case parts[0] == "projects" && len(parts) == 3 && parts[2] == "apps" && r.Method == http.MethodPost:
		f.createApp(w, parts[1], body)
	case parts[0] == "apps" && len(parts) == 2:
		f.one(w, r, f.apps, parts[1], body, appPatchable)
	default:
		problemJSON(w, 404, "not_found", "no route "+key)
	}
}

// one serves GET, PATCH and DELETE of one object.
func (f *fakeAPI) one(w http.ResponseWriter, r *http.Request, objects map[string]map[string]any, id string, body map[string]any, patchable []string) {
	if !strings.Contains(id, "_") {
		problemJSON(w, 400, "bad_request", "Invalid URL: malformed id")
		return
	}
	o, ok := objects[id]
	if !ok {
		problemJSON(w, 404, "not_found", "no such object")
		return
	}
	switch r.Method {
	case http.MethodGet:
		reply(w, 200, public(o))
	case http.MethodDelete:
		delete(objects, id)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		for k, v := range body {
			if !slices.Contains(patchable, k) {
				problemJSON(w, 400, "bad_request", "unknown field "+k)
				return
			}
			o[k] = store(k, v)
		}
		reply(w, 200, public(o))
	default:
		problemJSON(w, 405, "method_not_allowed", r.Method)
	}
}

// public is the object without its once-only client secret.
func public(o map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range o {
		if k != "client_secret" {
			out[k] = v
		}
	}
	return out
}

func (f *fakeAPI) createOrg(w http.ResponseWriter, b map[string]any) {
	slug, _ := b["slug"].(string)
	name, _ := b["name"].(string)
	if slug == "" || name == "" {
		problemJSON(w, 400, "bad_request", "slug and name are required")
		return
	}
	parent, _ := b["parent_id"].(string)
	if parent != "" && f.orgs[parent] == nil {
		problemJSON(w, 404, "not_found", "no such parent")
		return
	}
	id := f.id("org")
	o := map[string]any{"id": id, "slug": slug, "name": name, "parent_id": nil, "policy": map[string]any{}, "created_at": "2026-12-10T00:00:00Z"}
	if parent != "" {
		o["parent_id"] = parent
	}
	f.orgs[id] = o
	reply(w, 201, o)
}

func (f *fakeAPI) createProject(w http.ResponseWriter, b map[string]any) {
	org, _ := b["org_id"].(string)
	if f.orgs[org] == nil {
		problemJSON(w, 404, "not_found", "no such org")
		return
	}
	id := f.id("prj")
	p := map[string]any{"id": id, "org_id": org, "slug": b["slug"], "name": b["name"], "created_at": "2026-12-10T00:00:00Z"}
	f.projects[id] = p
	reply(w, 201, p)
}

var appPatchable = []string{
	"name", "description", "redirect_uris", "post_logout_redirect_uris", "allowed_scopes", "grant_types", "allowed_orgs",
	"authorization_details_types", "require_consent", "require_dpop", "require_par", "require_signed_request_object",
	"backchannel_logout_uri", "frontchannel_logout_uri", "resource_uri", "token_endpoint_auth_method", "jwks",
	"tls_client_auth_subject_dn", "tls_client_auth_san_dns", "tls_client_auth_san_uri", "tls_client_auth_san_ip", "tls_client_auth_san_email",
	"tls_client_certificate_bound_access_tokens",
	"backchannel_token_delivery_mode", "backchannel_client_notification_endpoint", "backchannel_user_notification",
}

var defaultGrants = map[string][]any{
	"web":     {"authorization_code", "refresh_token"},
	"spa":     {"authorization_code", "refresh_token"},
	"native":  {"authorization_code", "refresh_token"},
	"service": {"client_credentials"},
	"device":  {"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"},
}

// store is how the server keeps a value: empty lists and strings as null, JSON
// re-encoded (so the provider must compare it by meaning).
func store(k string, v any) any {
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return nil
		}
	case string:
		if x == "" && k != "name" {
			return nil
		}
	case map[string]any:
		b, _ := json.Marshal(x)
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		var out any
		_ = d.Decode(&out)
		return out
	}
	return v
}

func (f *fakeAPI) createApp(w http.ResponseWriter, project string, b map[string]any) {
	if f.projects[project] == nil {
		problemJSON(w, 404, "not_found", "no such project")
		return
	}
	kind, _ := b["app_type"].(string)
	grants, known := defaultGrants[kind]
	if !known {
		problemJSON(w, 400, "bad_request", "unknown app_type")
		return
	}
	for k := range b {
		if k != "app_type" && !slices.Contains(appPatchable, k) {
			problemJSON(w, 400, "bad_request", "unknown field "+k)
			return
		}
	}
	id := f.id("app")
	confidential := kind == "web" || kind == "service"
	a := map[string]any{"id": id, "project_id": project, "app_type": kind, "client_id": id, "confidential": confidential, "tenant_id": "ten_1"}
	for _, k := range appPatchable {
		a[k] = store(k, b[k])
	}
	// As the store: the type's grants only when the request leaves them out; an empty list stays empty.
	if g, given := b["grant_types"]; !given || g == nil {
		a["grant_types"] = grants
	} else if a["grant_types"] == nil {
		a["grant_types"] = []any{}
	}
	// The server sets every flag only when one of them (or another late field) is given.
	late := false
	for _, k := range []string{"require_consent", "require_dpop", "require_par", "require_signed_request_object", "tls_client_certificate_bound_access_tokens"} {
		late = late || b[k] == true
	}
	for _, k := range []string{"require_consent", "require_dpop", "require_par", "require_signed_request_object", "tls_client_certificate_bound_access_tokens"} {
		if late {
			a[k] = b[k] == true
		} else {
			a[k] = nil
		}
	}
	if a["backchannel_user_notification"] == nil {
		a["backchannel_user_notification"] = "email"
	}
	if confidential {
		a["client_secret"] = "secret-" + id
	}
	f.apps[id] = a
	reply(w, 201, a)
}
