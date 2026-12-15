import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { JSDOM } from "jsdom";
import { createElement as h } from "react";
import { AuthContext } from "react-oidc-context";
import { LoginButton, LogoutButton, RequireLogin, WorkspacePicker } from "../dist/index.js";

const dom = new JSDOM("", { url: "https://app.example/dashboard?view=team#activity", pretendToBeVisual: true });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
const { cleanup, fireEvent, render, screen, waitFor } = await import("@testing-library/react");
const originalFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = originalFetch;
});

function auth(overrides = {}) {
  return {
    settings: { authority: "https://app.example/" },
    events: { addSilentRenewError: () => () => {} },
    isAuthenticated: false,
    isLoading: false,
    ...overrides,
  };
}

function wrap(context, child) {
  return h(AuthContext.Provider, { value: context }, child);
}

const session = { isAuthenticated: true, user: { access_token: "access-token", profile: { sid: "session" } } };

test("buttons delegate to the configured OIDC manager", async () => {
  const calls = [];
  render(wrap(auth({
    signinRedirect: async (args) => { calls.push(["login", args]); },
    signoutRedirect: async (args) => { calls.push(["logout", args]); },
  }), [
    h(LoginButton, { key: "login" }),
    h(LogoutButton, { key: "logout", args: { state: "done" } }),
  ]));
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await waitFor(() => assert.equal(calls.length, 2));
  assert.deepEqual(calls, [
    ["login", { state: { returnTo: "/dashboard?view=team#activity" } }],
    ["logout", { state: "done" }],
  ]);
});

test("the guard waits during OIDC initialization and then redirects a signed-out user", async () => {
  const calls = [];
  const child = h(RequireLogin, { loading: "Checking session" }, "Protected");
  const context = auth({ signinRedirect: async (args) => { calls.push(args); } });
  const view = render(wrap({ ...context, isLoading: true }, child));
  assert.ok(screen.getByText("Checking session"));
  assert.equal(calls.length, 0);
  view.rerender(wrap(context, child));
  await waitFor(() => assert.equal(calls.length, 1));
  assert.equal(screen.queryByText("Protected"), null);
});

test("the guard discovers UserInfo and clears a revoked user on return to the app", async () => {
  let status = 200;
  let signins = 0;
  let removed = 0;
  const urls = [];
  globalThis.fetch = async (url, init) => {
    urls.push(url);
    if (url.endsWith("openid-configuration")) return Response.json({ userinfo_endpoint: "https://app.example/oidc/me" });
    assert.equal(init.headers.Authorization, "Bearer access-token");
    assert.equal(init.cache, "no-store");
    return new Response(null, { status });
  };
  const child = h(RequireLogin, { loading: "Checking session" }, "Protected");
  const signedOut = auth({ signinRedirect: async () => { signins++; } });
  const context = auth({
    ...session,
    removeUser: async () => { removed++; view.rerender(wrap(signedOut, child)); },
  });
  const view = render(wrap(context, child));
  await screen.findByText("Protected");
  assert.deepEqual(urls, ["https://app.example/.well-known/openid-configuration", "https://app.example/oidc/me"]);
  status = 401;
  fireEvent(window, new window.Event("pageshow"));
  await waitFor(() => assert.equal(removed, 1));
  await waitFor(() => assert.equal(signins, 1));
  assert.equal(screen.queryByText("Protected"), null);
});

test("a failed online check shows an error without erasing a valid local user", async () => {
  let removed = 0;
  globalThis.fetch = async () => new Response(null, { status: 503 });
  render(wrap(auth({ ...session, removeUser: async () => { removed++; } }),
    h(RequireLogin, { userInfoUrl: "https://app.example/oauth/userinfo" }, "Protected")));
  assert.match((await screen.findByRole("alert")).textContent, /503/);
  assert.equal(removed, 0);
  assert.equal(screen.queryByText("Protected"), null);
});

test("workspace changes save immediately, clear the previous project and start authorization", async () => {
  const writes = [];
  const signins = [];
  globalThis.fetch = async (input, init) => {
    const url = new URL(input);
    assert.equal(init.headers["X-OAuthz-CSRF"], "1");
    assert.equal(init.credentials, "same-origin");
    switch (url.pathname) {
      case "/api/v1/me":
        return Response.json({ session_id: "session", workspace: { org_id: "org-a", project_id: "project-a" } });
      case "/api/v1/orgs":
        assert.equal(url.searchParams.get("member_only"), "true");
        return url.searchParams.has("after")
          ? Response.json({ orgs: [{ id: "org-b", name: "Second org" }], next: null })
          : Response.json({ orgs: [{ id: "org-a", name: "First org" }], next: "org-a" });
      case "/api/v1/projects": {
        const first = url.searchParams.get("org_id") === "org-a";
        return Response.json({ projects: [first ? { id: "project-a", name: "First project" } : { id: "project-b", name: "Second project" }], next: null });
      }
      case "/api/v1/me/workspace":
        assert.equal(init.method, "PUT");
        writes.push(JSON.parse(init.body));
        return new Response(null, { status: 204 });
      default:
        throw new Error(`Unexpected request to ${url}`);
    }
  };
  render(wrap(auth({ ...session, signinRedirect: async (args) => { signins.push(args); } }), h(WorkspacePicker)));
  await screen.findByRole("option", { name: "First project" });
  fireEvent.change(screen.getByRole("combobox", { name: "Organization" }), { target: { value: "org-b" } });
  await screen.findByRole("option", { name: "Second project" });
  assert.equal(screen.queryByRole("option", { name: "First project" }), null);
  fireEvent.change(screen.getByRole("combobox", { name: "Project (optional)" }), { target: { value: "project-b" } });
  await waitFor(() => assert.equal(signins.length, 2));
  assert.deepEqual(writes, [
    { org_id: "org-b", project_id: null },
    { org_id: "org-b", project_id: "project-b" },
  ]);
  assert.equal(signins[1].state.returnTo, "/dashboard?view=team#activity");
});

test("the picker refuses to change the workspace of another browser session", async () => {
  globalThis.fetch = async () => Response.json({ session_id: "another-session" });
  render(wrap(auth(session), h(WorkspacePicker)));
  assert.match((await screen.findByRole("alert")).textContent, /same oauthz session/);
  assert.equal(screen.queryByRole("combobox"), null);
});

test("custom workspace controls receive captions, options and a working change callback", async () => {
  const writes = [];
  let redirected = 0;
  globalThis.fetch = async (input, init) => {
    const url = new URL(input);
    switch (url.pathname) {
      case "/api/v1/me":
        return Response.json({ session_id: "session", workspace: { org_id: "org-a", project_id: "project-a" } });
      case "/api/v1/orgs":
        return Response.json({ orgs: [{ id: "org-a", name: "First org" }], next: null });
      case "/api/v1/projects":
        assert.equal(url.searchParams.get("org_id"), "org-a");
        return Response.json({ projects: [{ id: "project-a", name: "First project" }], next: null });
      case "/api/v1/me/workspace":
        writes.push(JSON.parse(init.body));
        return new Response(null, { status: 204 });
      default:
        throw new Error(`Unexpected request to ${url}`);
    }
  };
  render(wrap(auth({ ...session, signinRedirect: async () => { redirected++; } }), h(WorkspacePicker, {
    labels: { organization: "Company", project: "Team", noOrganization: "All companies", noProject: "All teams" },
    renderSelect: ({ id, kind, value, options, disabled, onChange }) => h("select", {
      id, value, disabled,
      "data-kind": kind,
      onChange: (event) => onChange(event.target.value || undefined),
    }, options.map((option) => h("option", { key: option.value, value: option.value }, option.label))),
  })));
  const company = await screen.findByRole("combobox", { name: "Company" });
  assert.equal(company.dataset.kind, "organization");
  assert.equal(company.value, "org-a");
  assert.ok(screen.getByRole("option", { name: "All companies" }));
  await screen.findByRole("option", { name: "First project" });
  const team = screen.getByRole("combobox", { name: "Team" });
  assert.equal(team.dataset.kind, "project");
  assert.equal(team.value, "project-a");
  assert.ok(screen.getByRole("option", { name: "All teams" }));
  fireEvent.change(team, { target: { value: "" } });
  await waitFor(() => assert.equal(redirected, 1));
  assert.deepEqual(writes, [{ org_id: "org-a", project_id: null }]);
});
