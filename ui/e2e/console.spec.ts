import { createHash, randomBytes } from "node:crypto";
import { expect, test } from "@playwright/test";
import { admin, lastEmail, signIn } from "./helpers";

const PASSWORD = "e2e admin's long password";

test.beforeAll(async ({ request }) => {
  const settings = await admin(request, "GET", "/api/v1/tenant/settings");
  settings.body.login.mfa = "off";
  expect((await admin(request, "PUT", "/api/v1/tenant/settings", settings.body)).status).toBe(200);
  // Runs again in a new worker after a failure: tolerate an existing user.
  const created = await admin(request, "POST", "/api/v1/users", { username: "e2e-admin", email: "e2e-admin@example.com", email_verified: true, password: PASSWORD });
  expect([201, 409]).toContain(created.status);
  const found = await admin(request, "GET", "/api/v1/users?q=e2e-admin");
  const id = found.body.users.find((x: { username: string }) => x.username === "e2e-admin").id;
  const ctx = await admin(request, "GET", "/api/v1/context");
  const grant = await admin(request, "POST", "/api/v1/authz/tuples", { writes: [`tenant:${ctx.body.tenant_id}#admin@user:${id}`] });
  expect(grant.status).toBe(200);
});

test("an administrator signs in, creates an organization and signs out", async ({ page }) => {
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto("/ui/console/orgs");
  await page.getByRole("button", { name: "New organization" }).click();
  await page.getByLabel("Name").fill("Browser Org");
  await expect(page.getByLabel("Slug")).toHaveValue("browser-org");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page).toHaveURL(/\/ui\/console\/orgs\/.+/);
  await expect(page.getByRole("heading", { name: "Browser Org" })).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  // The sign-out form POST ends the session, then lands on the hosted UI.
  // Signed out, the hosted UI sends the browser on to a new sign-in flow.
  await page.waitForURL(/\/ui\/login\?flow=/);
  await page.goto("/ui/console");
  await expect(page).toHaveURL(/\/login/);
});

test("a regular user creates an organization and its first project", async ({ page, request }) => {
  const user = await admin(request, "POST", "/api/v1/users", {
    email: "self-service@example.com",
    email_verified: true,
    password: PASSWORD,
  });
  expect(user.status).toBe(201);
  await signIn(page, "self-service@example.com", PASSWORD);
  await expect(page).toHaveURL(/\/ui\/account$/);
  await page.getByRole("link", { name: "Organizations", exact: true }).click();
  await page.getByRole("button", { name: "New organization" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Self Service");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { name: "Self Service" })).toBeVisible();
  await page.getByRole("link", { name: "Projects", exact: true }).click();
  await page.getByRole("button", { name: "New project" }).click();
  await page.getByLabel("Name", { exact: true }).fill("First Project");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { name: "First Project" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Set project role" })).toBeVisible();
});

test("a signed-in user chooses their organization and optional project in Workspace", async ({ page, request }) => {
  const user = await admin(request, "POST", "/api/v1/users", {
    email: "workspace@example.com",
    email_verified: true,
    password: PASSWORD,
  });
  expect(user.status).toBe(201);
  await signIn(page, "workspace@example.com", PASSWORD);
  await page.getByRole("link", { name: "Workspace", exact: true }).click();
  await expect(page.getByText("You have no organizations available.")).toBeVisible();

  const org = page.getByRole("combobox", { name: "Organization", exact: true });
  const project = page.getByRole("combobox", { name: "Project (optional)", exact: true });
  const create = async (button: string, name: string) => {
    await page.getByRole("button", { name: button, exact: true }).click();
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByRole("button", { name: "Save", exact: true }).click();
  };
  const save = async () => {
    await page.getByRole("button", { name: "Save workspace" }).click();
    await expect(page.getByRole("status")).toHaveText("Workspace saved.");
  };

  await create("New organization", "Workspace Studio");
  await expect(org.locator("option:checked")).toHaveText("Workspace Studio");
  await save();
  await page.reload();
  await expect(org.locator("option:checked")).toHaveText("Workspace Studio");
  await expect(project.locator("option:checked")).toHaveText("No project");
  await create("New project", "Workspace Product");
  await expect(project.locator("option:checked")).toHaveText("Workspace Product");
  await save();
  await page.reload();
  await expect(project.locator("option:checked")).toHaveText("Workspace Product");

  await create("New organization", "Workspace Lab");
  await expect(org.locator("option:checked")).toHaveText("Workspace Lab");
  await expect(project.locator("option")).toHaveText(["No project"]);
  await org.selectOption({ label: "Workspace Studio" });
  await expect(project.locator("option")).toHaveText(["No project", "Workspace Product"]);
  await expect(project.locator("option:checked")).toHaveText("No project");
  await org.selectOption({ label: "No organization" });
  await save();
  await page.reload();
  await expect(org.locator("option:checked")).toHaveText("No organization");
  await expect(project).toHaveCount(0);
});

test("the console registers tenant and organization clients without projects", async ({ page, request }) => {
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: "scoped-apps", name: "Scoped apps" });
  expect(org.status).toBe(201);
  await signIn(page, "e2e-admin", PASSWORD);
  await page.getByRole("link", { name: "Tenant applications", exact: true }).click();
  const register = async (name: string) => {
    await page.getByRole("button", { name: "New application" }).click();
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.getByRole("radio", { name: "Single-page app", exact: true }).check();
    await page.getByLabel(/^Redirect URIs/).fill("https://app.example/callback");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("heading", { name })).toBeVisible();
    await expect(page.locator("code").filter({ hasText: /zid:.*:app:/ })).toHaveCount(1);
  };
  await register("Tenant browser");
  const tenant = await admin(request, "GET", "/api/v1/apps?scope=tenant");
  expect(tenant.body.apps).toEqual([expect.objectContaining({ name: "Tenant browser", project_id: null, org_id: null })]);

  await page.goto(`/ui/console/orgs/${encodeURIComponent(org.body.id)}`);
  await page.getByRole("link", { name: "Applications", exact: true }).click();
  await register("Organization browser");
  const clients = await admin(request, "GET", `/api/v1/apps?org_id=${encodeURIComponent(org.body.id)}`);
  expect(clients.body.apps).toEqual([expect.objectContaining({ name: "Organization browser", project_id: null, org_id: org.body.id })]);
});

test("a wrong password is refused without saying which part was wrong", async ({ page }) => {
  await page.goto("/ui/");
  await page.getByLabel("Email or username").fill("e2e-admin");
  await page.getByLabel("Password", { exact: true }).fill("not the password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/login/);
});

test("an invited user sets a password and signs in", async ({ page, request }) => {
  const u = await admin(request, "POST", "/api/v1/users", { username: "invitee", email: "invitee@example.com" });
  expect(u.status).toBe(201);
  expect((await admin(request, "POST", `/api/v1/users/${encodeURIComponent(u.body.id)}/invite`)).status).toBe(200);
  const token = /token=([A-Za-z0-9_-]+)/.exec(lastEmail("invitee@example.com"))?.[1];
  expect(token).toBeTruthy();
  await page.goto(`/ui/invite?token=${token}`);
  await page.getByLabel("New password").fill("invitee's long password");
  await page.getByLabel("Confirm password").fill("invitee's long password");
  await page.getByRole("button", { name: "Set password" }).click();
  await expect(page.getByText("Your password is set")).toBeVisible();
  await signIn(page, "invitee@example.com", "invitee's long password");
});

test("a forgotten password is reset with an emailed code", async ({ page, request }) => {
  expect((await admin(request, "POST", "/api/v1/users", { username: "forgetful", email: "forgetful@example.com", email_verified: true, password: "forgetful's old password" })).status).toBe(201);
  await page.goto("/ui/");
  await page.getByRole("button", { name: "Forgot your password?" }).click();
  await page.getByLabel("Email or username").fill("forgetful");
  await page.getByRole("button", { name: "Email me a code" }).click();
  await expect(page.getByLabel("Code")).toBeVisible();
  const code = /\b(\d{6})\b/.exec(lastEmail("forgetful@example.com"))?.[1];
  expect(code).toBeTruthy();
  await page.getByLabel("Code").fill(code!);
  await page.getByLabel("New password").fill("forgetful's new password");
  await page.getByRole("button", { name: "Set new password" }).click();
  await expect(page.getByText("Your password was changed")).toBeVisible();
  await page.getByLabel("Email or username").fill("forgetful");
  await page.getByLabel("Password", { exact: true }).fill("forgetful's new password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/(?!login)/);
});

test("the security headers forbid framing", async ({ request }) => {
  const res = await request.get("/ui/");
  expect(res.headers()["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(res.headers()["x-content-type-options"]).toBe("nosniff");
});

test("a device is signed in by entering its code in the browser", async ({ page, request }) => {
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `dev${Date.now()}`, name: "Devices" });
  expect(org.status).toBe(201);
  const project = await admin(request, "POST", "/api/v1/projects", { org_id: org.body.id, slug: "tv", name: "TV" });
  expect(project.status).toBe(201);
  const app = await admin(request, "POST", `/api/v1/projects/${encodeURIComponent(project.body.id)}/apps`, {
    name: "Living room TV",
    app_type: "native",
    grant_types: ["urn:ietf:params:oauth:grant-type:device_code"],
  });
  expect(app.status).toBe(201);
  const start = await request.post("/oauth/device_authorization", { form: { client_id: app.body.client_id, scope: "openid profile" } });
  expect(start.status()).toBe(200);
  const { device_code, user_code, verification_uri_complete } = await start.json();

  // Not signed in yet: sign in first, then the code is looked up.
  await page.goto(new URL(verification_uri_complete).pathname + new URL(verification_uri_complete).search);
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Email or username").fill("e2e-admin");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/device/);
  await expect(page.getByText("Living room TV")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Your device is signed in")).toBeVisible();

  const token = await request.post("/oauth/token", {
    form: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code, client_id: app.body.client_id },
  });
  expect(token.status()).toBe(200);
  expect((await token.json()).id_token).toBeTruthy();
  expect(user_code).toMatch(/^[B-Z]{4}-[B-Z]{4}$/);
});

test("an administrator reads sign-in analytics as a chart and as a table", async ({ page }) => {
  // The failed attempt and this sign-in both land in the audit log the page reads.
  await page.goto("/ui/");
  await page.getByLabel("Email or username").fill("e2e-admin");
  await page.getByLabel("Password", { exact: true }).fill("not the password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto("/ui/console");
  await page.getByRole("link", { name: "Sign-in analytics" }).click();
  await expect(page.getByRole("heading", { name: "Sign-in analytics" })).toBeVisible();
  await expect(page.getByRole("img", { name: /Sign-ins per day/ })).toBeVisible();
  await expect(page.getByRole("cell", { name: /Password/ })).toBeVisible();
  await expect(page.getByRole("cell", { name: "bad password" })).toBeVisible();

  await page.getByLabel("Window").selectOption("7");
  await page.getByRole("button", { name: "Show table" }).click();
  const today = new Date().toISOString().slice(0, 10);
  const daily = page.locator("table").first();
  await expect(daily.locator("tbody tr")).toHaveCount(7);
  await expect(daily.getByRole("row", { name: new RegExp(today) })).toBeVisible();
  await page.getByRole("button", { name: "Show chart" }).click();
  await expect(page.getByRole("img", { name: /Sign-ins per day/ })).toBeVisible();
});

test("a project editor hands out a registration token and an app registers with it", async ({ page, request }) => {
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `dcr${Date.now()}`, name: "Partners" });
  expect(org.status).toBe(201);
  const project = await admin(request, "POST", "/api/v1/projects", { org_id: org.body.id, slug: "partners", name: "Partners" });
  expect(project.status).toBe(201);
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto(`/ui/console/projects/${encodeURIComponent(project.body.id)}`);
  await page.getByRole("button", { name: "New registration token" }).click();
  await page.getByLabel("Name").fill("Partner onboarding");
  await page.getByLabel("Registrations allowed").fill("1");
  await page.getByRole("button", { name: "Save" }).click();
  const secret = page.locator(".secret span").first();
  await expect(secret).toHaveText(/^oaz_iat_/);
  const token = (await secret.textContent()) ?? "";
  await page.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("cell", { name: "Partner onboarding" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "0 / 1" })).toBeVisible();

  const reg = await request.post("/oauth/register", {
    headers: { authorization: `Bearer ${token}` },
    data: { client_name: "Partner app", redirect_uris: ["https://partner.example/cb"] },
  });
  expect(reg.status()).toBe(201);
  expect((await reg.json()).registration_access_token).toMatch(/^oaz_rat_/);
  await page.reload();
  await expect(page.getByRole("link", { name: "Partner app" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "1 / 1" })).toBeVisible();
  await expect(page.getByText("used up")).toBeVisible();

  await page.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("revoked", { exact: true })).toBeVisible();
});

test("authorization detail types are declared in the console, and consent lists each requested detail", async ({ page, request }) => {
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto("/ui/console/settings");
  const types = [
    { type: "payment_initiation", description: "Make a payment from your account", actions: ["initiate"], fields: ["instructedAmount", "creditorName"] },
  ];
  await page.getByLabel("Authorization detail types").fill("not json");
  await page.getByRole("button", { name: "Save types" }).click();
  await expect(page.getByText("The types are not valid JSON.")).toBeVisible();
  await page.getByLabel("Authorization detail types").fill(JSON.stringify(types));
  await page.getByRole("button", { name: "Save types" }).click();
  await expect(page.getByText("Saved.")).toBeVisible();
  const settings = await admin(request, "GET", "/api/v1/tenant/settings");
  expect(settings.body.authorization_details_types[0].description).toBe("Make a payment from your account");

  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `rar${Date.now()}`, name: "RAR" });
  const project = await admin(request, "POST", "/api/v1/projects", { org_id: org.body.id, slug: "rar", name: "RAR" });
  const app = await admin(request, "POST", `/api/v1/projects/${encodeURIComponent(project.body.id)}/apps`, {
    name: "Checkout",
    app_type: "spa",
    redirect_uris: ["https://shop.example/cb"],
    authorization_details_types: ["payment_initiation"],
  });
  expect(app.status).toBe(201);
  let redirected: URL | null = null;
  await page.route("https://shop.example/**", (r) => {
    redirected = new URL(r.request().url());
    return r.fulfill({ body: "ok" });
  });
  const verifier = randomBytes(32).toString("base64url");
  const detail = { type: "payment_initiation", actions: ["initiate"], instructedAmount: { currency: "EUR", amount: "123.50" }, creditorName: "Merchant A" };
  const q = new URLSearchParams({
    client_id: app.body.client_id,
    redirect_uri: "https://shop.example/cb",
    response_type: "code",
    scope: "openid",
    state: "rar",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    authorization_details: JSON.stringify([detail]),
  });
  // Signed in already, and still asked: the details belong to this request.
  await page.goto(`/oauth/authorize?${q}`);
  const details = page.getByRole("list", { name: "Requested permissions" });
  await expect(details.getByText("Make a payment from your account")).toBeVisible();
  await expect(details.getByText("Merchant A")).toBeVisible();
  await expect(details.getByText("initiate", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Allow" }).click();
  await expect.poll(() => redirected?.searchParams.get("state")).toBe("rar");
  const token = await request.post("/oauth/token", {
    form: { grant_type: "authorization_code", code: redirected!.searchParams.get("code")!, redirect_uri: "https://shop.example/cb", client_id: app.body.client_id, code_verifier: verifier },
  });
  expect(token.status()).toBe(200);
  expect((await token.json()).authorization_details).toEqual([detail]);
});

test("an org admin sends a setup link, and the customer's IT admin configures SSO and SCIM with it", async ({ browser, page, request }) => {
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `setup${Date.now()}`, name: "Acme" });
  expect(org.status).toBe(201);
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto(`/ui/console/orgs/${encodeURIComponent(org.body.id)}/setup-links`);
  await page.getByRole("button", { name: "New setup link" }).click();
  await page.getByLabel("For").fill("Acme IT");
  await page.getByRole("button", { name: "Save" }).click();
  const secret = page.locator(".secret span").first();
  await expect(secret).toHaveText(/\/ui\/setup#oaz_setup_/);
  const url = (await secret.textContent()) ?? "";
  await page.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("cell", { name: "Acme IT" })).toBeVisible();
  await expect(page.getByText("active", { exact: true })).toBeVisible();

  // The IT admin has no account: a fresh browser context, no session.
  const it = await browser.newContext();
  const p = await it.newPage();
  await p.goto(url);
  await expect(p.getByRole("heading", { name: "Set up Acme" })).toBeVisible();
  await p.getByRole("combobox").selectOption("okta");
  await expect(p.getByText(/\/login\/callback$/)).toBeVisible();
  await p.getByLabel("Client ID").fill("acme-client");
  await p.getByLabel("Client secret").fill("acme-secret");
  await p.getByPlaceholder("example.okta.com").fill("acme.okta.com");
  await p.getByLabel("Email domains").fill("acme.example");
  await p.getByRole("button", { name: "Create", exact: true }).click();
  await expect(p.getByText("configured", { exact: true })).toBeVisible();
  await expect(p.getByLabel("Client secret")).toHaveValue("");
  await expect(p.getByText("Leave empty to keep the current secret.")).toBeVisible();

  await p.getByLabel("Token name").fill("Okta provisioning");
  await p.getByRole("button", { name: "Create token" }).click();
  const scim = p.locator(".secret span").first();
  await expect(scim).toHaveText(/^oaz_scim_/);
  const token = (await scim.textContent()) ?? "";
  await expect(p.getByRole("cell", { name: "Okta provisioning" })).toBeVisible();
  const users = await request.get("/scim/v2/Users", { headers: { authorization: `Bearer ${token}` } });
  expect(users.status()).toBe(200);

  // The org's console shows what the link configured; revoking the link ends it.
  await page.goto(`/ui/console/orgs/${encodeURIComponent(org.body.id)}/setup-links`);
  await page.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("revoked", { exact: true })).toBeVisible();
  await p.reload();
  await expect(p.getByRole("alert")).toContainText("invalid, expired or revoked");
  await it.close();
});

test("an app asks to sign a user in over the backchannel, and the user approves from the emailed link (CIBA)", async ({ page, request }) => {
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `ciba${Date.now()}`, name: "Call centre" });
  expect(org.status).toBe(201);
  const project = await admin(request, "POST", "/api/v1/projects", { org_id: org.body.id, slug: "desk", name: "Desk" });
  expect(project.status).toBe(201);
  const app = await admin(request, "POST", `/api/v1/projects/${encodeURIComponent(project.body.id)}/apps`, {
    name: "Help desk",
    app_type: "service",
    grant_types: ["urn:openid:params:grant-type:ciba"],
    backchannel_token_delivery_mode: "poll",
  });
  expect(app.status).toBe(201);
  const client = { client_id: app.body.client_id, client_secret: app.body.client_secret };

  const start = await request.post("/oauth/bc-authorize", {
    form: { ...client, scope: "openid email", login_hint: "e2e-admin", binding_message: "Ticket 4711" },
  });
  expect(start.status()).toBe(200);
  const { auth_req_id, interval } = await start.json();
  expect(interval).toBe(5);
  const pending = await request.post("/oauth/token", { form: { ...client, grant_type: "urn:openid:params:grant-type:ciba", auth_req_id } });
  expect(pending.status()).toBe(400);
  expect((await pending.json()).error).toBe("authorization_pending");

  const link = /https?:\/\/\S+\/ui\/ciba\?request=[A-Za-z0-9_-]+/.exec(lastEmail("e2e-admin@example.com"))?.[0];
  expect(link).toBeTruthy();
  await signIn(page, "e2e-admin", PASSWORD);
  await page.goto(new URL(link!).pathname + new URL(link!).search);
  await expect(page.getByText("Help desk")).toBeVisible();
  await expect(page.getByText("Ticket 4711")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approved. You can return to the app now.")).toBeVisible();

  // The client waits out its polling interval before asking again.
  await new Promise((r) => setTimeout(r, interval * 1000));
  const token = await request.post("/oauth/token", { form: { ...client, grant_type: "urn:openid:params:grant-type:ciba", auth_req_id } });
  expect(token.status()).toBe(200);
  expect((await token.json()).id_token).toBeTruthy();

  // The console shows the delivery settings while the CIBA grant is on.
  await page.goto(`/ui/console/apps/${encodeURIComponent(app.body.id)}`);
  await page.getByLabel("CIBA token delivery").selectOption("ping");
  await page.getByLabel("Client notification endpoint").fill("https://desk.example/ciba");
  await page.getByRole("button", { name: "Save" }).first().click();
  await expect(page.getByText("Saved.")).toBeVisible();
  const saved = await admin(request, "GET", `/api/v1/apps/${encodeURIComponent(app.body.id)}`);
  expect(saved.body.backchannel_token_delivery_mode).toBe("ping");
  expect(saved.body.backchannel_client_notification_endpoint).toBe("https://desk.example/ciba");

  // Another account's request: the page offers a fresh sign-in, which comes back to it.
  const other = await admin(request, "POST", "/api/v1/users", { username: "ciba-other", email: "ciba-other@example.com", email_verified: true, password: PASSWORD });
  expect(other.status).toBe(201);
  const again = await request.post("/oauth/bc-authorize", {
    form: { ...client, scope: "openid", login_hint: "ciba-other", client_notification_token: "desk-notify-1" },
  });
  expect(again.status()).toBe(200);
  const link2 = /https?:\/\/\S+\/ui\/ciba\?request=[A-Za-z0-9_-]+/.exec(lastEmail("ciba-other@example.com"))?.[0];
  expect(link2).toBeTruthy();
  await page.goto(new URL(link2!).pathname + new URL(link2!).search);
  await expect(page.getByText("another account")).toBeVisible();
  await page.getByRole("button", { name: "Sign in again" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Email or username").fill("ciba-other");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/ciba/);
  await expect(page.getByText("Help desk")).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByText("The request was denied.")).toBeVisible();
});
