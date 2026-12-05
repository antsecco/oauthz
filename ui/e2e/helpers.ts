import { readFileSync } from "node:fs";
import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const PAT = () => readFileSync(process.env.E2E_PAT_FILE ?? "../target/e2e/bootstrap.pat", "utf8").trim();

/** A management API call with the bootstrap super admin's token. */
export async function admin(request: APIRequestContext, method: string, path: string, data?: unknown) {
  const res = await request.fetch(path, { method, data, headers: { authorization: `Bearer ${PAT()}` } });
  const text = await res.text();
  return { status: res.status(), body: text ? JSON.parse(text) : null };
}

/** The newest email or SMS the server's log provider "sent" to `to` (the server logs JSON). */
export function lastEmail(to: string): string {
  const log = readFileSync(process.env.E2E_LOG ?? "../target/e2e/server.log", "utf8");
  const sent = log
    .split("\n")
    .filter((l) => l.startsWith("{"))
    .map((l) => JSON.parse(l))
    .filter((e) => e.to === to && (e.text ?? e.body));
  if (!sent.length) throw new Error(`no message to ${to}`);
  const last = sent[sent.length - 1];
  return String(last.text ?? last.body);
}

export async function signIn(page: Page, login: string, password: string) {
  await page.goto("/ui/");
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Email or username").fill(login);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/(?!login)/);
}
