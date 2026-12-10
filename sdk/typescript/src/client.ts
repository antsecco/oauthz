import { operations, type Operations, type Problem } from "./operations.ts";

export type OperationName = keyof Operations;
export type Args<K extends OperationName> = Operations[K]["args"];
export type Result<K extends OperationName> = Operations[K]["response"];

/** One typed method per operation: `api.orgsCreate({ body })`. Arguments are optional when nothing in them is required. */
export type Api = {
  [K in OperationName]: Operations[K]["required"] extends true ? (args: Args<K>) => Promise<Result<K>> : (args?: Args<K>) => Promise<Result<K>>;
};

/** Operations that return a page: a `next` cursor beside one list. */
export type PagedOperation = {
  [K in OperationName]: Result<K> extends { next: string | null } ? ("query" extends keyof Args<K> ? K : never) : never;
}[OperationName];

/** The element type of a paged operation's list. */
export type Item<K extends PagedOperation> = {
  [P in Exclude<keyof Result<K>, "next">]: Result<K>[P] extends Array<infer E> ? E : never;
}[Exclude<keyof Result<K>, "next">];

/** A bearer token, or a function that returns one (called before every request, so it can refresh). */
export type TokenSource = string | (() => string | Promise<string>);

export interface ClientOptions {
  /** The tenant's origin, e.g. `https://auth.example.com`. The API lives under `/api/v1` on every tenant host. */
  baseUrl: string;
  /** A personal or service-account access token (`oaz_pat_…`), or an OAuth access token with the `oauthz:api` scope. */
  token?: TokenSource;
  /** Extra headers sent with every request. */
  headers?: Record<string, string>;
  /** The fetch implementation; defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

/** An error the API answered with: an RFC 9457 problem. `code` is the last segment of `type`, e.g. `forbidden`. */
export class OauthzError extends Error {
  readonly status: number;
  readonly code: string;
  readonly problem: Problem;

  constructor(status: number, problem: Problem) {
    super(problem.detail ?? problem.title ?? `HTTP ${status}`);
    this.name = "OauthzError";
    this.status = status;
    this.problem = problem;
    this.code = problem.type?.split("/").pop() ?? String(status);
  }
}

type Query = Record<string, unknown>;

/** A client for one tenant's management API. */
export class Oauthz {
  /** Every operation as a typed method. */
  readonly api: Api;
  readonly #base: string;
  readonly #token: TokenSource | undefined;
  readonly #headers: Record<string, string>;
  readonly #fetch: typeof fetch;

  constructor(options: ClientOptions) {
    const base = new URL(options.baseUrl);
    if (base.protocol !== "https:" && base.protocol !== "http:") throw new TypeError(`baseUrl must be an https URL, not ${base.protocol}`);
    // As the oauthz CLI: the token goes only over HTTPS or to this machine.
    if (base.protocol === "http:" && !loopback(base.hostname)) {
      throw new TypeError(`refusing to send a token over plain http to ${base.hostname}: use https (plain http is allowed only to this machine)`);
    }
    this.#base = base.href.replace(/\/+$/, "");
    this.#token = options.token;
    this.#headers = { ...options.headers };
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    const api: Record<string, (args?: object) => Promise<unknown>> = {};
    for (const name of Object.keys(operations)) api[name] = (args) => this.call(name as OperationName, args as never);
    this.api = api as Api;
  }

  /** Calls an operation by name. */
  async call<K extends OperationName>(name: K, ...[args]: Operations[K]["required"] extends true ? [Args<K>] : [Args<K>?]): Promise<Result<K>> {
    const op = operations[name];
    const given = (args ?? {}) as Record<string, unknown> & { query?: Query; body?: unknown };
    const path = op.path.replace(/\{([^}]+)\}/g, (_, p: string) => {
      const value = given[p];
      if (typeof value !== "string" || value === "") throw new TypeError(`${name}: missing path parameter ${p}`);
      return encodeURIComponent(value);
    });
    const url = new URL(this.#base + path);
    for (const [k, v] of Object.entries(given.query ?? {})) {
      for (const one of Array.isArray(v) ? v : [v]) if (one !== undefined && one !== null) url.searchParams.append(k, String(one));
    }
    const headers: Record<string, string> = { accept: "application/json", ...this.#headers };
    const token = typeof this.#token === "function" ? await this.#token() : this.#token;
    if (token) headers.authorization = `Bearer ${token}`;
    let body: string | undefined;
    if (given.body !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(given.body);
    }
    // Redirects are not followed, so the token is never sent anywhere else.
    const res = await this.#fetch(url, { method: op.method, headers, body, redirect: "manual" });
    const text = await res.text();
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      const to = res.headers.get("location") ?? "another URL";
      throw new OauthzError(res.status, { status: res.status, title: `redirected to ${to}; redirects are not followed, so the token is not sent there: use that URL as baseUrl` });
    }
    if (!res.ok) throw new OauthzError(res.status, problem(res.status, res.headers.get("content-type"), text));
    if (op.response === "none" || text === "") return undefined as Result<K>;
    if (op.response === "text") return text as Result<K>;
    return JSON.parse(text) as Result<K>;
  }

  /** Every item of a list operation, following `next` until the last page. */
  async *paginate<K extends PagedOperation>(name: K, ...[args]: Operations[K]["required"] extends true ? [Args<K>] : [Args<K>?]): AsyncGenerator<Item<K>> {
    const given = (args ?? {}) as { query?: Query };
    let after = given.query?.after as string | undefined;
    for (;;) {
      const page = (await this.call(name, { ...given, query: { ...given.query, after } } as never)) as Record<string, unknown>;
      const list = Object.entries(page).find(([k, v]) => k !== "next" && Array.isArray(v));
      if (!list) throw new TypeError(`${name}: the response holds no list`);
      yield* list[1] as Item<K>[];
      if (typeof page.next !== "string" || page.next === "") return;
      after = page.next;
    }
  }
}

function problem(status: number, contentType: string | null, text: string): Problem {
  if (contentType && /json/i.test(contentType)) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Problem;
    } catch {
      // Not JSON after all: fall through to the plain-text problem.
    }
  }
  return { status, title: text.trim() || `HTTP ${status}` };
}

/** Hosts that are this machine: loopback addresses and localhost names (RFC 6761). */
function loopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}
