import { pub } from "./routes";

// Same-origin API client. The browser session cookie authenticates; every
// request carries the CSRF header the server requires for cookie auth.

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const CSRF_HEADER = "X-OAuthz-CSRF";

function codeOf(body: unknown): string {
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    if (typeof b.error === "string") return b.error;
    if (typeof b.type === "string") return b.type.split("/").pop() ?? "error";
  }
  return "error";
}

function messageOf(body: unknown, status: number): string {
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    for (const k of ["detail", "error_description", "message", "title"]) {
      if (typeof b[k] === "string" && b[k]) return b[k] as string;
    }
  }
  return `Request failed (${status})`;
}

export async function request<T = any>(method: string, path: string, body?: unknown, opts: { redirectOn401?: boolean; headers?: Record<string, string> } = {}): Promise<T> {
  const headers: Record<string, string> = { [CSRF_HEADER]: "1", Accept: "application/json", ...opts.headers };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(pub(path), {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const code = codeOf(data);
    if (code === "reauthentication_required") {
      reauthenticate();
    } else if (code === "impersonation_ended" && opts.redirectOn401 !== false) {
      // The impersonation expired or was revoked: give the impersonator their own session back.
      void fetch(pub("/login/impersonate/restore"), { method: "POST", credentials: "same-origin", headers: { [CSRF_HEADER]: "1" } })
        .catch(() => undefined)
        .then(() => window.location.assign(pub("/ui/")));
    } else if (res.status === 401 && path.startsWith("/api/") && opts.redirectOn401 !== false) {
      signIn();
    }
    throw new ApiError(res.status, code, messageOf(data, res.status));
  }
  return data as T;
}

export const api = {
  get: <T = any>(p: string) => request<T>("GET", p),
  post: <T = any>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T = any>(p: string, b?: unknown) => request<T>("PUT", p, b ?? {}),
  patch: <T = any>(p: string, b?: unknown) => request<T>("PATCH", p, b ?? {}),
  del: <T = any>(p: string) => request<T>("DELETE", p),
  /** Every row of a paginated list (`next` cursors), up to `max` rows. */
  list: async <T = any>(p: string, key: string, max = 5000): Promise<T[]> => {
    const out: T[] = [];
    let after: string | null = null;
    do {
      const sep = p.includes("?") ? "&" : "?";
      const page: any = await request("GET", p + sep + "limit=500" + (after ? `&after=${encodeURIComponent(after)}` : ""));
      out.push(...((page?.[key] ?? []) as T[]));
      after = page?.next ?? null;
    } while (after && out.length < max);
    return out;
  },
};

function here(): string {
  return window.location.pathname + window.location.search;
}

/** Sends the browser through the hosted sign-in and back here. */
export function signIn(returnTo = here()) {
  window.location.assign(pub(`/login/start?return_to=`) + `${encodeURIComponent(returnTo)}`);
}

/** Sensitive changes need a fresh sign-in. */
export function reauthenticate(returnTo = here()) {
  window.location.assign(pub(`/login/start?prompt=login&return_to=`) + `${encodeURIComponent(returnTo)}`);
}

/**
 * Signs out with a top-level form POST, so the server can answer with the
 * front-channel logout page of the apps this session signed in to.
 */
export function signOut() {
  const f = document.createElement("form");
  f.method = "POST";
  f.action = pub("/login/logout");
  document.body.appendChild(f);
  f.submit();
}

export function qs(params: Record<string, string | number | undefined | null | boolean>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : "";
}

export function enc(id: string): string {
  return encodeURIComponent(id);
}
