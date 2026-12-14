// The hosted login's stages (REQ-UI-003): TOTP enrollment and step-up,
// recovery codes, email codes, passkeys and consent.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { admin, lastEmail, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

function base32(s: string): Buffer {
  const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) bits += a.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

function totp(secret: string, step = Math.floor(Date.now() / 30000)): string {
  const c = Buffer.alloc(8);
  c.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", base32(secret)).update(c).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}

async function setMfa(request: Parameters<typeof admin>[0], mode: "off" | "enrolled" | "required") {
  const s = await admin(request, "GET", "/api/v1/tenant/settings");
  s.body.login.mfa = mode;
  expect((await admin(request, "PUT", "/api/v1/tenant/settings", s.body)).status).toBe(200);
}

async function setEmailOtp(request: Parameters<typeof admin>[0], enabled: boolean) {
  const s = await admin(request, "GET", "/api/v1/tenant/settings");
  s.body.login.email_otp = enabled;
  expect((await admin(request, "PUT", "/api/v1/tenant/settings", s.body)).status).toBe(200);
}

async function identify(page: Page, login: string, password: string) {
  await page.goto("/ui/");
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Email or username").fill(login);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

async function signOut(page: Page) {
  await page.goto("/ui/account");
  await page.getByRole("button", { name: "Sign out" }).click();
  // Signed out, the hosted UI sends the browser on to a new sign-in flow.
  await page.waitForURL(/\/ui\/login\?flow=/);
}

test.describe("with MFA required", () => {
  let originalEmailOtp = false;
  test.beforeAll(async ({ request }) => {
    const settings = await admin(request, "GET", "/api/v1/tenant/settings");
    originalEmailOtp = settings.body.login.email_otp;
    await setMfa(request, "required");
  });
  test.afterAll(async ({ request }) => {
    await setMfa(request, "off");
    await setEmailOtp(request, originalEmailOtp);
  });

  test("a user without a factor enrolls TOTP, saves recovery codes, then steps up with TOTP", async ({ page, request }) => {
    const pw = "totp user's long password";
    expect((await admin(request, "POST", "/api/v1/users", { username: "totp-user", password: pw })).status).toBe(201);
    await identify(page, "totp-user", pw);
    await expect(page.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
    await expect(page.getByAltText("QR code for your authenticator app")).toBeVisible();
    await page.getByText("Can't scan? Enter the key manually").click();
    const secret = (await page.locator(".secret").textContent())!.replace(/\s/g, "");
    const enrolledAt = Math.floor(Date.now() / 30000);
    await page.getByLabel("Code").fill(totp(secret, enrolledAt));
    await page.getByRole("button", { name: "Verify and continue" }).click();

    await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
    const codes = await page.locator(".codes span").allTextContents();
    expect(codes.length).toBeGreaterThanOrEqual(8);
    const cont = page.getByRole("button", { name: "Continue" });
    await expect(cont).toBeDisabled();
    await page.getByLabel("I have saved these codes").check();
    await cont.click();
    await expect(page).toHaveURL(/\/ui\/(?!login)/);

    await signOut(page);
    await identify(page, "totp-user", pw);
    await expect(page.getByRole("heading", { name: "Verify it's you" })).toBeVisible();
    // A code is accepted once: use the next time step's.
    await page.getByLabel("Code").fill(totp(secret, enrolledAt + 1));
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page).toHaveURL(/\/ui\/(?!login)/);

    // A recovery code works once as the second step.
    await signOut(page);
    await identify(page, "totp-user", pw);
    await page.getByRole("button", { name: /Recovery code/ }).click();
    await page.getByLabel("Recovery code").fill(codes[0]);
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page).toHaveURL(/\/ui\/(?!login)/);
  });

  test("a user with a verified email steps up with an emailed code", async ({ page, request }) => {
    await setEmailOtp(request, true);
    const pw = "email user's long password";
    expect((await admin(request, "POST", "/api/v1/users", { username: "email-user", email: "email-user@example.com", email_verified: true, password: pw })).status).toBe(201);
    await identify(page, "email-user", pw);
    await expect(page.getByRole("heading", { name: "Verify it's you" })).toBeVisible();
    const emailMethod = page.getByRole("button", { name: /Code by email/ });
    if (await emailMethod.isVisible()) await emailMethod.click();
    await page.getByRole("button", { name: "Send code" }).click();
    await expect(page.getByLabel("Code")).toBeVisible();
    const code = /\b(\d{6})\b/.exec(lastEmail("email-user@example.com"))?.[1];
    expect(code).toBeTruthy();
    await page.getByLabel("Code").fill("000000" === code ? "111111" : "000000");
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page.getByRole("alert")).toBeVisible();
    await page.getByLabel("Code").fill(code!);
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page).toHaveURL(/\/ui\/(?!login)/);
  });
});

test("a user adds a passkey and signs in with it", async ({ page, request }) => {
  const pw = "passkey user's long password";
  expect((await admin(request, "POST", "/api/v1/users", { username: "passkey-user", email: "passkey-user@example.com", email_verified: true, password: pw })).status).toBe(201);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await signIn(page, "passkey-user", pw);
  await page.goto("/ui/account/security");
  await page.locator(".card", { hasText: "Passkeys" }).getByRole("button", { name: "Add" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Create passkey" }).click();
  // The first strong factor comes with recovery codes.
  await expect(page.getByRole("heading", { name: "Your new recovery codes" })).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator(".card", { hasText: "Passkeys" }).getByRole("table")).toBeVisible();

  await signOut(page);
  await page.goto("/ui/");
  await expect(page).toHaveURL(/\/login/);
  await page.getByRole("button", { name: /Sign in with a passkey/ }).click();
  await expect(page).toHaveURL(/\/ui\/(?!login)/);
  await page.goto("/ui/account");
  await expect(page.locator(".kv").getByText("passkey-user@example.com")).toBeVisible();
});

test("an app that asks for consent shows its scopes, and Allow returns a code", async ({ page, request }) => {
  const pw = "consent user's long password";
  expect((await admin(request, "POST", "/api/v1/users", { username: "consent-user", password: pw })).status).toBe(201);
  const org = await admin(request, "POST", "/api/v1/orgs", { slug: `consent${Date.now()}`, name: "Consent" });
  const project = await admin(request, "POST", "/api/v1/projects", { org_id: org.body.id, slug: "rp", name: "RP" });
  const app = await admin(request, "POST", `/api/v1/projects/${encodeURIComponent(project.body.id)}/apps`, {
    name: "Photo printer",
    app_type: "spa",
    redirect_uris: ["https://rp.example/cb"],
    require_consent: true,
  });
  expect(app.status).toBe(201);
  let redirected: URL | null = null;
  await page.route("https://rp.example/**", (r) => {
    redirected = new URL(r.request().url());
    return r.fulfill({ body: "ok" });
  });
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const q = new URLSearchParams({
    client_id: app.body.client_id,
    redirect_uri: "https://rp.example/cb",
    response_type: "code",
    scope: "openid profile email",
    state: "st",
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  await page.goto(`/oauth/authorize?${q}`);
  await page.getByLabel("Email or username").fill("consent-user");
  await page.getByLabel("Password", { exact: true }).fill(pw);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: /Photo printer wants to/ })).toBeVisible();
  await expect(page.getByRole("listitem")).not.toHaveCount(0);
  await page.getByRole("button", { name: "Allow" }).click();
  await expect.poll(() => redirected?.searchParams.get("state")).toBe("st");
  const code = redirected!.searchParams.get("code")!;
  const token = await request.post("/oauth/token", {
    form: { grant_type: "authorization_code", code, redirect_uri: "https://rp.example/cb", client_id: app.body.client_id, code_verifier: verifier },
  });
  expect(token.status()).toBe(200);
  expect((await token.json()).id_token).toBeTruthy();
});
