// The public paths of the server's well-known routes. The server injects
// them into the page (<meta name="oauthz-routes">) when an operator has
// remapped any; without it the defaults apply.

export type Routes = { ui: string; api: string; login: string; device: string; ciba: string; setup: string };

const DEFAULTS: Routes = { ui: "/ui", api: "/api/v1", login: "/login", device: "/oauth/device", ciba: "/oauth/ciba", setup: "/setup" };

function load(): Routes {
  if (typeof document === "undefined") return DEFAULTS;
  const raw = document.querySelector('meta[name="oauthz-routes"]')?.getAttribute("content");
  if (!raw) return DEFAULTS;
  try {
    const r = JSON.parse(raw) as Partial<Routes>;
    const out = { ...DEFAULTS };
    for (const k of Object.keys(DEFAULTS) as (keyof Routes)[]) {
      const v = r[k];
      if (typeof v === "string" && v.startsWith("/") && !v.startsWith("//")) out[k] = v.replace(/\/+$/, "") || "/";
    }
    return out;
  } catch {
    return DEFAULTS;
  }
}

export const routes: Routes = load();

/** The public form of an internal path such as `/api/v1/me` or `/ui/`. */
export function pub(internal: string): string {
  for (const k of Object.keys(DEFAULTS) as (keyof Routes)[]) {
    const p = DEFAULTS[k];
    if (internal === p || internal.startsWith(p + "/") || internal.startsWith(p + "?")) {
      const base = routes[k] === "/" ? "" : routes[k];
      return base + internal.slice(p.length) || "/";
    }
  }
  return internal;
}
