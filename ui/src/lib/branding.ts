import { pub } from "./routes";

// Applies the tenant's / org's branding (resolved by the server from the
// host name) to the page: theme variables, logo, favicon, custom CSS and
// text overrides.

export interface Theme {
  primary_color?: string | null;
  background_color?: string | null;
  text_color?: string | null;
  error_color?: string | null;
  font_family?: string | null;
  border_radius?: string | null;
  dark?: Theme | null;
}

export interface Branding {
  display_name?: string | null;
  logo_url?: string | null;
  logo_dark_url?: string | null;
  logo_link_url?: string | null;
  favicon_url?: string | null;
  theme?: Theme;
  custom_css?: string | null;
  texts?: Record<string, Record<string, string>>;
  terms_url?: string | null;
  privacy_url?: string | null;
  support_email?: string | null;
  hide_powered_by?: boolean | null;
}

let current: Branding = {};

function vars(theme: Theme | null | undefined): string {
  if (!theme) return "";
  const m: [keyof Theme, string][] = [
    ["primary_color", "--primary"],
    ["background_color", "--bg"],
    ["text_color", "--text"],
    ["error_color", "--danger"],
    ["font_family", "--font"],
    ["border_radius", "--radius"],
  ];
  const out = m.filter(([k]) => typeof theme[k] === "string" && theme[k]).map(([k, v]) => `${v}: ${theme[k] as string};`);
  // A tenant's primary colour also drives links and focus rings, with white
  // text on buttons, as before the default theme had separate accents.
  if (theme.primary_color) out.push(`--accent: ${theme.primary_color};`, "--on-primary: #fff;");
  return out.join(" ");
}

export async function loadBranding(): Promise<Branding> {
  try {
    const res = await fetch(pub("/api/v1/branding"), { credentials: "same-origin" });
    current = res.ok ? await res.json() : {};
  } catch {
    current = {};
  }
  apply(current);
  return current;
}

export function apply(b: Branding) {
  const style = document.getElementById("oauthz-theme") ?? document.head.appendChild(Object.assign(document.createElement("style"), { id: "oauthz-theme" }));
  const light = vars(b.theme);
  const dark = vars(b.theme?.dark);
  // Values are validated server-side (no `;`, `{`, `}` or url()).
  style.textContent = `:root { ${light} } ${dark ? `@media (prefers-color-scheme: dark) { :root { ${dark} } }` : ""}`;
  customCss = b.custom_css ?? "";
  applyCustomCss();
  if (b.favicon_url) {
    const link = document.querySelector<HTMLLinkElement>("link[rel=icon]");
    if (link) link.href = b.favicon_url;
  }
}

let customCssSuppressed = false;
let customCss = "";

function applyCustomCss() {
  const custom = document.getElementById("oauthz-custom") ?? document.head.appendChild(Object.assign(document.createElement("style"), { id: "oauthz-custom" }));
  custom.textContent = customCssSuppressed ? "" : customCss;
}

/**
 * Tenant CSS is switched off while someone is impersonating, so it cannot
 * hide or restyle the impersonation banner and watermark.
 */
export function suppressCustomCss(on: boolean) {
  customCssSuppressed = on;
  applyCustomCss();
}

export function branding(): Branding {
  return current;
}

/** A text override for the user's language (`texts[lang][key]`), or the default. */
export function t(key: string, fallback: string): string {
  const texts = current.texts ?? {};
  for (const lang of [...navigator.languages, "en"]) {
    const short = lang.split("-")[0];
    const hit = texts[lang]?.[key] ?? texts[short]?.[key];
    if (hit) return hit;
  }
  return fallback;
}
