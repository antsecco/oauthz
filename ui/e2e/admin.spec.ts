// Branding (REQ-UI-002), permission-limited console (REQ-UI-005),
// impersonation banner and watermark (REQ-IMP-007) and sign-in through an
// external OIDC identity provider (REQ-UI-003).
import { createServer, type Server } from "node:http";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { admin, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

async function user(request: APIRequestContext, username: string, password: string, extra: object = {}): Promise<string> {
  const r = await admin(request, "POST", "/api/v1/users", { username, password, ...extra });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.id;
}

async function grant(request: APIRequestContext, ...tuples: string[]) {
  expect((await admin(request, "POST", "/api/v1/authz/tuples", { writes: tuples })).status).toBe(200);
}

async function tenantId(request: APIRequestContext): Promise<string> {
  return (await admin(request, "GET", "/api/v1/context")).body.tenant_id;
}

const cssVar = (page: Page, name: string) => page.evaluate((n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim(), name);

test.beforeAll(async ({ request }) => {
  const settings = await admin(request, "GET", "/api/v1/tenant/settings");
  settings.body.login.mfa = "off";
  expect((await admin(request, "PUT", "/api/v1/tenant/settings", settings.body)).status).toBe(200);
});

test("the hosted UI renders the tenant's branding", async ({ page, request }) => {
  const before = (await admin(request, "GET", "/api/v1/tenant")).body.branding ?? {};
  const logo = "data:image/svg+xml;base64," + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>').toString("base64");
  const logoDark = "data:image/svg+xml;base64," + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"/>').toString("base64");
  const branding = {
    display_name: "Branded Inc",
    logo_url: logo,
    logo_dark_url: logoDark,
    logo_link_url: "/app/home",
    favicon_url: "/favicon-branded.ico",
    theme: { primary_color: "#123456", dark: { primary_color: "#abcdef" } },
    custom_css: ".auth-card { outline: 7px solid rgb(1, 2, 3); }",
    texts: { en: { "login.forgot": "Lost your password?" } },
  };
  expect((await admin(request, "PATCH", "/api/v1/tenant", { branding })).status).toBe(200);
  try {
    await page.emulateMedia({ colorScheme: "light" });
    await page.goto("/ui/");
    await expect(page).toHaveURL(/\/login/);
    await expect(page.locator(`img[src="${logo}"]`)).toBeVisible();
    await expect(page.getByRole("link", { name: "Branded Inc", exact: true })).toHaveAttribute("href", "/app/home");
    await expect(page.locator(".auth-card svg.mark")).toHaveCount(1); // only the "Secured by oauthz" mark
    await expect(page.getByRole("button", { name: "Lost your password?" })).toBeVisible();
    expect(await cssVar(page, "--primary")).toBe("#123456");
    expect(await page.locator(".auth-card").evaluate((e) => getComputedStyle(e).outlineColor)).toBe("rgb(1, 2, 3)");
    expect(await page.locator("link[rel=icon]").getAttribute("href")).toBe("/favicon-branded.ico");
    await page.emulateMedia({ colorScheme: "dark" });
    expect(await cssVar(page, "--primary")).toBe("#abcdef");
    await expect.poll(() => page.locator(`img[src="${logo}"]`).evaluate((e) => (e as HTMLImageElement).currentSrc)).toBe(logoDark);
  } finally {
    expect((await admin(request, "PATCH", "/api/v1/tenant", { branding: before })).status).toBe(200);
  }
});

test("without a tenant logo, the hosted UI shows the oauthz mark", async ({ page, request }) => {
  const before = (await admin(request, "GET", "/api/v1/tenant")).body.branding ?? {};
  expect(before.logo_url ?? null).toBeNull();
  await page.goto("/ui/");
  await expect(page).toHaveURL(/\/login/);
  await expect(page.locator(".auth-card .brand svg.mark")).toBeVisible();
  await expect(page.locator(".auth-card .brand img")).toHaveCount(0);
  await expect(page.locator(".auth-card .brand a")).toHaveAttribute("href", "/");
});

test("the console shows only what the signed-in person may administer, and the API agrees", async ({ page, request }) => {
  const pw = "plain user's long password";
  await user(request, "plain-user", pw);
  await signIn(page, "plain-user", pw);
  await expect(page).toHaveURL(/\/ui\/account$/);
  await page.goto("/ui/console");
  const nav = page.locator("nav.sidebar");
  await expect(nav.getByRole("link", { name: "Organizations" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Sign-in & sessions" })).toHaveCount(0);
  const status = await page.evaluate(async () => (await fetch("/api/v1/users", { headers: { "x-oauthz-csrf": "1" } })).status);
  expect(status).toBe(403);
  await page.context().clearCookies();

  // An organization administrator gets the directory and apps, not the
  // tenant's sign-in, integration or security settings.
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `perm${Date.now()}`, name: "Permissions Org" });
  expect(org.status).toBe(201);
  const orgAdmin = await user(request, "org-admin", "org admin's long password");
  const m = await admin(request, "POST", `/api/v1/orgs/${encodeURIComponent(org.body.id)}/members`, { principal_id: orgAdmin, role: "admin" });
  expect([200, 201, 204]).toContain(m.status);
  await signIn(page, "org-admin", "org admin's long password");
  await page.goto("/ui/console");
  await expect(nav.getByRole("link", { name: "Organizations" })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Projects", exact: true })).toBeVisible();
  for (const hidden of ["Users", "Applications", "Sign-in & sessions", "General", "Identity providers", "Signing keys", "Roles", "Audit log", "Tenants"]) {
    await expect(nav.getByRole("link", { name: hidden, exact: true })).toHaveCount(0);
  }
  await page.getByRole("link", { name: "Organizations" }).click();
  await expect(page.getByText("Permissions Org")).toBeVisible();
  // Admin-only pages send the person back to the overview.
  for (const adminPage of ["settings", "general", "branding"]) {
    await page.goto(`/ui/console/${adminPage}`);
    await expect(page).toHaveURL(/\/ui\/console$/);
  }
  const settings = await page.evaluate(async () => (await fetch("/api/v1/tenant/settings", { headers: { "x-oauthz-csrf": "1" } })).status);
  expect(settings).toBe(403);
});

test("an impersonator sees a banner and watermark on every page, then stops", async ({ page, request }) => {
  const tid = await tenantId(request);
  const actor = await user(request, "support-agent", "support agent's long password", { display_name: "Sam Support" });
  await grant(request, `tenant:${tid}#admin@user:${actor}`, `tenant:${tid}#impersonator@user:${actor}`);
  const target = await user(request, "customer", "customer's long password", { display_name: "Casey Customer" });

  await signIn(page, "support-agent", "support agent's long password");
  await page.goto(`/ui/console/users/${encodeURIComponent(target)}`);
  await page.getByRole("button", { name: "Impersonate" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Reason").fill("TICKET-42 cannot see invoices");
  await dialog.getByRole("button", { name: "Start impersonating" }).click();

  const banner = page.locator(".imp-banner");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("Sam Support");
  await expect(banner).toContainText("is impersonating");
  await expect(banner).toContainText("Casey Customer");
  await expect(banner).toContainText("TICKET-42 cannot see invoices");
  await expect(banner).toContainText(/ends in \d+/);
  await expect(banner.getByRole("button", { name: /close|dismiss/i })).toHaveCount(0);
  const mark = page.locator(".imp-watermark");
  await expect(mark).toBeAttached();
  const box = await mark.boundingBox();
  const vp = page.viewportSize()!;
  expect(box!.width).toBeGreaterThanOrEqual(vp.width);
  expect(box!.height).toBeGreaterThanOrEqual(vp.height);
  expect(await mark.evaluate((e) => getComputedStyle(e).pointerEvents)).toBe("none");
  expect(await page.title()).toContain("Impersonating");

  // On every page, and tenant CSS cannot hide it.
  const before = (await admin(request, "GET", "/api/v1/tenant")).body.branding ?? {};
  expect((await admin(request, "PATCH", "/api/v1/tenant", { branding: { ...before, custom_css: ".imp-banner, .imp-watermark { display: none !important; }" } })).status).toBe(200);
  try {
    await page.goto("/ui/account/sessions");
    await expect(page.locator(".imp-banner")).toBeVisible();
    await expect(page.locator(".imp-watermark")).toBeVisible();
  } finally {
    expect((await admin(request, "PATCH", "/api/v1/tenant", { branding: before })).status).toBe(200);
  }

  await page.locator(".imp-banner").getByRole("button", { name: "Stop impersonating" }).click();
  await expect(page.locator(".imp-banner")).toHaveCount(0, { timeout: 10_000 });
  await page.goto("/ui/account");
  await expect(page.locator(".imp-banner")).toHaveCount(0);
  await expect(page.locator(".kv").getByText("support-agent")).toBeVisible();
});

/** A minimal OpenID provider: discovery, authorize (redirects straight back), token, JWKS. */
async function mockIdp(): Promise<{ issuer: string; server: Server; email: string }> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "ES256", use: "sig" };
  const nonces = new Map<string, string>();
  const email = `idp-${randomUUID().slice(0, 8)}@example.com`;
  let issuer = "";
  const b64 = (v: object | Buffer) => (Buffer.isBuffer(v) ? v : Buffer.from(JSON.stringify(v))).toString("base64url");
  const server = createServer((req, res) => {
    const url = new URL(req.url!, issuer);
    const json = (v: object) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(v));
    };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, id_token_signing_alg_values_supported: ["ES256"] });
    }
    if (url.pathname === "/jwks") return json({ keys: [jwk] });
    if (url.pathname === "/authorize") {
      const code = randomUUID();
      nonces.set(code, url.searchParams.get("nonce") ?? "");
      const back = new URL(url.searchParams.get("redirect_uri")!);
      back.searchParams.set("code", code);
      back.searchParams.set("state", url.searchParams.get("state")!);
      res.writeHead(302, { location: back.toString() });
      return res.end();
    }
    if (url.pathname === "/token") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const code = new URLSearchParams(body).get("code")!;
        const now = Math.floor(Date.now() / 1000);
        const head = b64({ alg: "ES256", kid: "k1", typ: "JWT" });
        const claims = b64({ iss: issuer, aud: "e2e-client", sub: "idp-user-1", email, email_verified: true, name: "Idp Person", nonce: nonces.get(code), iat: now, exp: now + 300 });
        const sig = sign("sha256", Buffer.from(`${head}.${claims}`), { key: privateKey, dsaEncoding: "ieee-p1363" });
        json({ access_token: "at", token_type: "Bearer", id_token: `${head}.${claims}.${b64(sig)}` });
      });
      return;
    }
    res.statusCode = 404;
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  issuer = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
  return { issuer, server, email };
}

test("a new user signs in through an external OpenID provider", async ({ page, request }) => {
  const idp = await mockIdp();
  const created = await admin(request, "POST", "/api/v1/idps", {
    kind: "oidc",
    name: "Mock Corp SSO",
    config: { client_id: "e2e-client", issuer: idp.issuer, jit_users: true },
  });
  expect(created.status, JSON.stringify(created.body)).toBe(201);
  try {
    await page.goto("/ui/");
    await expect(page).toHaveURL(/\/login/);
    await page.getByRole("link", { name: "Mock Corp SSO" }).click();
    await expect(page).toHaveURL(/\/ui\/(?!login)/);
    await page.goto("/ui/account");
    await expect(page.locator(".kv").getByText(idp.email)).toBeVisible();
  } finally {
    await admin(request, "DELETE", `/api/v1/idps/${encodeURIComponent(created.body.id)}`);
    idp.server.close();
  }
});
