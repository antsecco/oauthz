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
  /** Where a refused redirect pointed (its `Location`), if the error is one. */
  readonly location?: string;

  constructor(status: number, problem: Problem, location?: string) {
    super(problem.detail ?? problem.title ?? `HTTP ${status}`);
    this.name = "OauthzError";
    this.status = status;
    this.problem = problem;
    this.code = problem.type?.split("/").pop() ?? String(status);
    if (location !== undefined) this.location = location;
  }
}

type Query = Record<string, unknown>;

/** The arguments of an operation: required unless the operation needs none. A union of names needs them if any member does. */
export type CallArgs<K extends OperationName> = Operations[K]["required"] extends false ? [Args<K>?] : [Args<K>];

/** A client for one tenant's management API. */
export class Oauthz {
  /** Every operation as a typed method. */
  readonly api: Api;
  readonly #base: string;
  readonly #token: TokenSource | undefined;
  readonly #headers: Headers;
  readonly #fetch: typeof fetch;

  constructor(options: ClientOptions) {
    const base = new URL(options.baseUrl);
    // The operation's path is appended to the base, so it can hold a path prefix but nothing after it.
    if (base.search || base.hash || options.baseUrl.includes("?") || options.baseUrl.includes("#")) {
      throw new TypeError("baseUrl must not have a query or a fragment");
    }
    if (base.protocol !== "https:" && base.protocol !== "http:") throw new TypeError(`baseUrl must be an https URL, not ${base.protocol}`);
    // As the oauthz CLI: the token goes only over HTTPS or to this machine.
    if (base.protocol === "http:" && !loopback(base.hostname)) {
      throw new TypeError(`refusing to send a token over plain http to ${base.hostname}: use https (plain http is allowed only to this machine)`);
    }
    this.#base = base.href.replace(/\/+$/, "");
    this.#token = options.token;
    this.#headers = new Headers(options.headers);
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    const api: Record<string, (args?: object) => Promise<unknown>> = {};
    for (const name of Object.keys(operations)) api[name] = (args) => this.call(name as OperationName, args as never);
    this.api = api as Api;
  }

  /** Calls an operation by name. */
  async call<K extends OperationName>(name: K, ...[args]: CallArgs<K>): Promise<Result<K>> {
    const op = operations[name];
    const given = (args ?? {}) as Record<string, unknown> & { query?: Query; body?: unknown };
    const path = op.path.replace(/\{([^}]+)\}/g, (_, p: string) => {
      const value = given[p];
      if (typeof value !== "string" || value === "") throw new TypeError(`${name}: missing path parameter ${p}`);
      // URL parsing would resolve these as directory steps, calling another path.
      if (value === "." || value === "..") throw new TypeError(`${name}: path parameter ${p} must not be ${JSON.stringify(value)}`);
      return encodeURIComponent(value);
    });
    const url = new URL(this.#base + path);
    for (const [k, v] of Object.entries(given.query ?? {})) {
      for (const one of Array.isArray(v) ? v : [v]) if (one !== undefined && one !== null && one !== "") url.searchParams.append(k, String(one));
    }
    // Header names are case-insensitive: one value each, the caller's Accept wins, the token and body type win over the caller's.
    const headers = new Headers({ accept: "application/json" });
    for (const [k, v] of this.#headers) headers.set(k, v);
    const token = typeof this.#token === "function" ? await this.#token() : this.#token;
    if (token) headers.set("authorization", `Bearer ${token}`);
    let body: string | undefined;
    if (given.body !== undefined) {
      headers.set("content-type", "application/json");
      body = JSON.stringify(given.body);
    }
    // Redirects are not followed, so the token is never sent anywhere else.
    const res = await this.#fetch(url, { method: op.method, headers, body, redirect: "manual" });
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      // The body is not needed, and failing to read it must not hide the redirect.
      res.body?.cancel().catch(() => {});
      const to = res.headers.get("location") ?? undefined;
      throw new OauthzError(
        res.status,
        { status: res.status, title: `redirected to ${to ?? "another URL"}; redirects are not followed, so the token is not sent there: check that baseUrl is the tenant's URL` },
        to,
      );
    }
    const text = await res.text();
    if (!res.ok) throw new OauthzError(res.status, problem(res.status, res.headers.get("content-type"), text));
    if (op.response === "none" || res.status === 204) return undefined as Result<K>;
    if (op.response === "text") return text as Result<K>;
    if (text === "") throw new TypeError(`${name}: the response has no JSON body`);
    return JSON.parse(text) as Result<K>;
  }

  /** Every item of a list operation, following `next` until the last page. */
  async *paginate<K extends PagedOperation>(name: K, ...[args]: CallArgs<K>): AsyncGenerator<Item<K>> {
    // A copy: changing the caller's arguments between pages must not mix filters with another listing's cursor.
    const given = structuredClone((args ?? {}) as { query?: Query });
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
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const p = parsed as Record<string, unknown>;
        // A problem whose standard members have the wrong types is not one.
        if (["type", "title", "detail", "instance"].every((k) => p[k] === undefined || typeof p[k] === "string") && (p.status === undefined || typeof p.status === "number")) {
          return parsed as Problem;
        }
      }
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
