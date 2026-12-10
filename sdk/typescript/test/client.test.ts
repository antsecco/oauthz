import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { Oauthz, OauthzError, operations, type Operations } from "../src/index.ts";

interface Seen {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

/** A fetch that records each request and answers from `replies` in order. */
function fake(...replies: Array<{ status?: number; body?: string; type?: string | null }>) {
  const seen: Seen[] = [];
  const fetch = (async (url: URL, init: RequestInit) => {
    seen.push({ url: String(url), method: String(init.method), headers: Object.fromEntries(init.headers as Headers), body: init.body as string | undefined });
    const r = replies.shift() ?? {};
    const headers = new Headers();
    if (r.type !== null) headers.set("content-type", r.type ?? "application/json");
    const status = r.status ?? 200;
    return new Response(status === 204 ? null : (r.body ?? ""), { status, headers });
  }) as unknown as typeof globalThis.fetch;
  return { fetch, seen };
}

const BASE = "https://auth.example.com";

describe("Oauthz", () => {
  it("refuses a base URL that is not https, or plain http to another machine", () => {
    assert.throws(() => new Oauthz({ baseUrl: "ftp://auth.example.com" }), /https URL, not ftp:/);
    assert.throws(() => new Oauthz({ baseUrl: "not a url" }), TypeError);
    for (const host of ["auth.example.com", "10.0.0.1", "127.example.com", "localhost.example.com", "[::2]"]) {
      assert.throws(() => new Oauthz({ baseUrl: `http://${host}` }), /refusing to send a token over plain http to .*plain http is allowed only to this machine/, host);
    }
    for (const host of ["localhost:8080", "api.localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3:9", "[::1]:8080"]) new Oauthz({ baseUrl: `http://${host}` });
  });

  it("refuses a base URL with a query or a fragment, which would swallow the operation's path", () => {
    for (const url of [`${BASE}/tenant?region=us`, `${BASE}/#frag`, `${BASE}/?`, `${BASE}#`]) {
      assert.throws(() => new Oauthz({ baseUrl: url }), /baseUrl must not have a query or a fragment/, url);
    }
  });

  it("does not follow redirects, and names where they point", async () => {
    let init: RequestInit | undefined;
    const redirect = (async (_: URL, i: RequestInit) => {
      init = i;
      return new Response(null, { status: 308, headers: { location: "https://auth.example.com/api/v1/context" } });
    }) as unknown as typeof globalThis.fetch;
    const client = new Oauthz({ baseUrl: "http://localhost:8080", fetch: redirect });
    await assert.rejects(client.api.context(), (e: unknown) => {
      assert.ok(e instanceof OauthzError);
      assert.equal(e.status, 308);
      assert.match(e.message, /^redirected to https:\/\/auth\.example\.com\/api\/v1\/context; redirects are not followed.*check that baseUrl is the tenant's URL$/);
      assert.equal(e.location, "https://auth.example.com/api/v1/context");
      return true;
    });
    assert.equal(init?.redirect, "manual");
    // A redirect whose body cannot be read is still reported as the redirect.
    const broken = (async () =>
      new Response(new ReadableStream({ pull: (c) => c.error(new Error("reset")) }), { status: 302, headers: { location: "https://elsewhere.example/" } })) as unknown as typeof globalThis.fetch;
    await assert.rejects(new Oauthz({ baseUrl: BASE, fetch: broken }).api.context(), (e: unknown) => e instanceof OauthzError && e.status === 302 && e.location === "https://elsewhere.example/");
    // A browser hides the redirect (an opaque response with status 0).
    const opaque = (async () => ({ type: "opaqueredirect", status: 0, ok: false, headers: new Headers(), text: async () => "" })) as unknown as typeof globalThis.fetch;
    await assert.rejects(new Oauthz({ baseUrl: BASE, fetch: opaque }).api.context(), (e: unknown) => e instanceof OauthzError && /redirected to another URL/.test(e.message) && e.location === undefined);
  });

  it("calls each operation's method and path, with the token, headers and JSON body", async () => {
    const f = fake({ status: 201, body: JSON.stringify({ id: "org_1", slug: "acme" }) });
    const client = new Oauthz({ baseUrl: `${BASE}/`, token: "oaz_pat_x", headers: { "x-trace": "1" }, fetch: f.fetch });
    const org = await client.api.orgsCreate({ body: { slug: "acme", name: "Acme" } });
    assert.equal(org.id, "org_1");
    assert.deepEqual(f.seen[0], {
      url: `${BASE}/api/v1/orgs`,
      method: "POST",
      headers: { accept: "application/json", "x-trace": "1", authorization: "Bearer oaz_pat_x", "content-type": "application/json" },
      body: JSON.stringify({ slug: "acme", name: "Acme" }),
    });
  });

  it("keeps a path prefix in the base URL", async () => {
    const f = fake({ body: "{}" });
    await new Oauthz({ baseUrl: `${BASE}/tenant-a///`, fetch: f.fetch }).call("context");
    assert.equal(f.seen[0].url, `${BASE}/tenant-a/api/v1/context`);
  });

  it("sends no authorization or content type when there is no token or body", async () => {
    const f = fake({ body: "{}" });
    await new Oauthz({ baseUrl: BASE, fetch: f.fetch }).api.context();
    assert.deepEqual(f.seen[0].headers, { accept: "application/json" });
    assert.equal(f.seen[0].body, undefined);
  });

  it("merges headers whatever their case: the caller's Accept wins, the token and body type win over the caller's", async () => {
    const f = fake({ status: 201, body: "{}" });
    const headers = { Accept: "application/vnd.x+json", "Content-Type": "text/plain", Authorization: "Basic eA==", "X-Trace": "1" };
    await new Oauthz({ baseUrl: BASE, token: "oaz_pat_x", headers, fetch: f.fetch }).api.orgsCreate({ body: { slug: "a", name: "A" } });
    assert.deepEqual(f.seen[0].headers, { accept: "application/vnd.x+json", authorization: "Bearer oaz_pat_x", "content-type": "application/json", "x-trace": "1" });
  });

  it("asks a token function before every request", async () => {
    const f = fake({ body: "{}" }, { body: "{}" }, { body: "{}" });
    let n = 0;
    const client = new Oauthz({ baseUrl: BASE, token: async () => `t${++n}`, fetch: f.fetch });
    await client.api.context();
    await client.api.context();
    assert.deepEqual(
      f.seen.map((s) => s.headers.authorization),
      ["Bearer t1", "Bearer t2"],
    );
    const empty = new Oauthz({ baseUrl: BASE, token: () => "", fetch: f.fetch });
    await empty.api.context();
    assert.equal(f.seen[2].headers.authorization, undefined);
  });

  it("encodes path parameters and refuses a missing one", async () => {
    const f = fake({ body: "{}" });
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    await client.api.orgsGetOne({ id: "a/b c" });
    assert.equal(f.seen[0].url, `${BASE}/api/v1/orgs/a%2Fb%20c`);
    await assert.rejects(client.call("orgsGetOne", { id: "" }), /orgsGetOne: missing path parameter id/);
    await assert.rejects(client.call("orgsGetOne", {} as never), /missing path parameter id/);
    await assert.rejects(client.call("orgsGetOne", { id: "." }), /orgsGetOne: path parameter id must not be "\."/);
    await assert.rejects(client.call("orgsGetOne", { id: ".." }), /must not be "\.\."/);
    assert.equal(f.seen.length, 1);
  });

  it("writes query parameters, repeating arrays and leaving out empty values", async () => {
    const f = fake({ body: JSON.stringify({ next: null, orgs: [] }) });
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    const query = { parent_id: undefined, after: null, q: "", limit: 5, tag: ["a", "", "b"], flag: true } as unknown as Operations["orgsList"]["args"]["query"];
    await client.api.orgsList({ query });
    assert.equal(f.seen[0].url, `${BASE}/api/v1/orgs?limit=5&tag=a&tag=b&flag=true`);
  });

  it("uses the global fetch by default", async () => {
    const saved = globalThis.fetch;
    const f = fake({ body: JSON.stringify({ ok: 1 }) });
    globalThis.fetch = f.fetch;
    try {
      assert.deepEqual(await new Oauthz({ baseUrl: BASE }).call("context"), { ok: 1 });
    } finally {
      globalThis.fetch = saved;
    }
    assert.equal(f.seen.length, 1);
  });

  it("reads each kind of success response", async () => {
    const f = fake(
      { status: 204 },
      { body: "a\nb\n", type: "application/x-ndjson" },
      { body: "", type: "application/x-ndjson" },
      { body: "[1]", type: null },
      { status: 204 },
      { body: "" },
    );
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    assert.equal(await client.api.orgsRemove({ id: "org_1" }), undefined);
    assert.equal(await client.api.auditExport(), "a\nb\n");
    // Resuming after the last event: an empty export, still a string.
    assert.equal(await client.api.auditExport(), "");
    assert.deepEqual(await client.api.context(), [1]);
    assert.equal(await client.api.context(), undefined);
    await assert.rejects(client.api.context(), /context: the response has no JSON body/);
  });

  it("throws the API's problem as an OauthzError", async () => {
    const problem = { type: "https://oauthz.dev/errors/forbidden", title: "Forbidden", status: 403, detail: "not allowed here" };
    const f = fake(
      { status: 403, body: JSON.stringify(problem), type: "application/problem+json" },
      { status: 404, body: JSON.stringify({ title: "Not found" }), type: "application/problem+json" },
      { status: 500, body: "{}", type: "application/json" },
      { status: 502, body: "<html>bad gateway</html>", type: "text/html" },
      { status: 503, body: "  ", type: null },
      { status: 400, body: "{not json", type: "application/json" },
      { status: 400, body: "[1,2]", type: "application/json" },
      { status: 400, body: "null", type: "application/json" },
      { status: 502, body: JSON.stringify({ type: 502 }), type: "application/json" },
      { status: 502, body: JSON.stringify({ title: ["x"] }), type: "application/json" },
      { status: 502, body: JSON.stringify({ status: "bad" }), type: "application/json" },
      { status: 409, body: JSON.stringify({ type: "https://oauthz.dev/errors/conflict", status: 409, instance: "/x", field: "slug" }), type: "application/json" },
    );
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    const caught = async () => {
      try {
        await client.api.context();
      } catch (e) {
        assert.ok(e instanceof OauthzError);
        return e;
      }
      assert.fail("no error");
    };
    const forbidden = await caught();
    assert.deepEqual([forbidden.name, forbidden.status, forbidden.code, forbidden.message], ["OauthzError", 403, "forbidden", "not allowed here"]);
    assert.deepEqual(forbidden.problem, problem);
    const missing = await caught();
    assert.deepEqual([missing.code, missing.message], ["404", "Not found"]);
    const bare = await caught();
    assert.deepEqual([bare.code, bare.message], ["500", "HTTP 500"]);
    const html = await caught();
    assert.deepEqual([html.message, html.problem], ["<html>bad gateway</html>", { status: 502, title: "<html>bad gateway</html>" }]);
    const blank = await caught();
    assert.equal(blank.message, "HTTP 503");
    assert.equal((await caught()).message, "{not json");
    assert.equal((await caught()).message, "[1,2]");
    assert.equal((await caught()).message, "null");
    // Members of the wrong type: a problem built from the answer, not a TypeError.
    for (const text of ['{"type":502}', '{"title":["x"]}', '{"status":"bad"}']) {
      const bad = await caught();
      assert.deepEqual([bad.status, bad.code, bad.message, bad.problem], [502, "502", text, { status: 502, title: text }]);
    }
    const conflict = await caught();
    assert.deepEqual([conflict.code, (conflict.problem as Record<string, unknown>).field], ["conflict", "slug"]);
  });

  it("follows next through every page", async () => {
    const f = fake(
      { body: JSON.stringify({ apps: [{ id: "a1" }, { id: "a2" }], next: "c1" }) },
      { body: JSON.stringify({ apps: [{ id: "a3" }], next: "" }) },
      { body: JSON.stringify({ next: null, orgs: [{ id: "o1" }] }) },
    );
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    const ids: string[] = [];
    for await (const app of client.paginate("projectsListApps", { id: "prj_1", query: { limit: 2, after: "c0" } })) ids.push(app.id);
    assert.deepEqual(ids, ["a1", "a2", "a3"]);
    assert.deepEqual(
      f.seen.map((s) => s.url),
      [`${BASE}/api/v1/projects/prj_1/apps?limit=2&after=c0`, `${BASE}/api/v1/projects/prj_1/apps?limit=2&after=c1`],
    );
    const orgs = [];
    for await (const org of client.paginate("orgsList")) orgs.push(org);
    assert.deepEqual(orgs, [{ id: "o1" }]);
    assert.equal(f.seen[2].url, `${BASE}/api/v1/orgs`);
  });

  it("keeps the arguments it started with for every page", async () => {
    const f = fake({ body: JSON.stringify({ orgs: [{ id: "o1" }], next: "c1" }) }, { body: JSON.stringify({ orgs: [{ id: "o2" }], next: null }) });
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    const args = { query: { parent_id: "org_a" } };
    for await (const _ of client.paginate("orgsList", args)) args.query.parent_id = "org_b";
    assert.deepEqual(
      f.seen.map((s) => s.url),
      [`${BASE}/api/v1/orgs?parent_id=org_a`, `${BASE}/api/v1/orgs?parent_id=org_a&after=c1`],
    );
  });

  it("refuses to page through a response without a list", async () => {
    const f = fake({ body: JSON.stringify({ next: null, count: 3 }) });
    const client = new Oauthz({ baseUrl: BASE, fetch: f.fetch });
    await assert.rejects(async () => {
      for await (const _ of client.paginate("orgsList")) void _;
    }, /orgsList: the response holds no list/);
  });
});

describe("operations", () => {
  it("has one entry for each operation in openapi.json, with its method, path and success status", () => {
    const spec = JSON.parse(readFileSync(new URL("../../../crates/server/openapi.json", import.meta.url), "utf8"));
    const expected: Record<string, { method: string; path: string; status: number }> = {};
    for (const [path, item] of Object.entries<Record<string, { operationId: string; responses: Record<string, unknown> }>>(spec.paths)) {
      for (const [method, op] of Object.entries(item)) {
        const name = op.operationId.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());
        const status = Number(Object.keys(op.responses).find((s) => s.startsWith("2")));
        expected[name] = { method: method.toUpperCase(), path, status };
      }
    }
    const actual = Object.fromEntries(Object.entries(operations).map(([k, v]) => [k, { method: v.method, path: v.path, status: v.status }]));
    assert.deepEqual(actual, expected);
  });
});
