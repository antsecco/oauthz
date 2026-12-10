# TypeScript SDK

`sdk/typescript` (`@oauthz/sdk`) is a typed client for the
[management API](API.md#management-api). Its operation table is generated
from [`openapi.json`](../crates/server/openapi.json) by
`scripts/gen-sdk.py`, so every operation has a method, with the types of its
path and query parameters, request body and response.

```ts
import { Oauthz, OauthzError } from "@oauthz/sdk";

const oauthz = new Oauthz({
  baseUrl: "https://acme.auth.example.com",
  token: process.env.OAUTHZ_TOKEN, // or () => fetchFreshToken()
});

const org = await oauthz.api.orgsCreate({ body: { slug: "acme", name: "Acme" } });
const project = await oauthz.api.projectsCreateProject({ body: { org_id: org.id, slug: "shop", name: "Shop" } });
await oauthz.api.projectsCreateApp({
  id: project.id,
  body: { name: "Storefront", app_type: "spa", redirect_uris: ["https://shop.example/callback"] },
});

for await (const app of oauthz.paginate("projectsListApps", { id: project.id })) {
  console.log(app.client_id);
}

try {
  await oauthz.api.orgsGetOne({ id: "zid:eu1:org:…" });
} catch (e) {
  if (e instanceof OauthzError && e.code === "not_found") console.log("gone");
  else throw e;
}
```

## Calls

* **Method names** are the operation ids in camelCase: `orgs_create` is
  `api.orgsCreate`, `projects_list_apps` is `api.projectsListApps`.
  `call("orgsCreate", args)` is the same call by name.
* **Arguments** are one object: path parameters by name (`{ id }`), query
  parameters under `query` (empty strings, `null` and `undefined` are left
  out), the JSON body under `body`. The argument is optional when nothing in
  it is required. A patch field set to `null` clears it; left out, it is
  unchanged.
* **Headers** given in `headers` are merged by name whatever their case: they
  can replace `Accept`, but not the bearer token or the JSON content type.
* **Responses** are the decoded JSON, the text of a non-JSON answer
  (`auditExport` returns NDJSON, an empty string when there is nothing new),
  or `undefined` for 204. A JSON operation answered with no body throws.
* **Pages**: `paginate(name, args)` yields every item of a list operation
  that pages with `after` and `next` (orgs, projects, apps, …), following
  `next` until the last page; `query.limit` sets the page size. It copies the
  arguments when it starts, so changing them while iterating does not change
  later pages.
* **Errors**: a 4xx or 5xx answer throws `OauthzError` with `status`,
  `code` (the last segment of the problem's `type`, e.g. `forbidden`) and
  the whole RFC 9457 `problem`.

## Transport

Like the [CLI](CLI.md), the client sends the token only over HTTPS, or over
plain http to this machine (`localhost`, `*.localhost`, `127.0.0.0/8`,
`[::1]`), and does not follow redirects: a 3xx answer throws an
`OauthzError` naming where it points (also in its `location`). `baseUrl` is
the tenant's URL, with a path prefix if the server is mounted under one, but
no query or fragment.

The token may be a function, called before every request, so it can return
a fresh OAuth access token (with the `oauthz:api` scope) when the last one
expires.

Mutual TLS is the server's default. In Node.js, give a client certificate
through your own `fetch`, here with an [undici](https://undici.nodejs.org) agent (`npm install undici`):

```ts
import { readFileSync } from "node:fs";
import { Agent } from "undici";

const dispatcher = new Agent({
  connect: { cert: readFileSync("client.pem"), key: readFileSync("client-key.pem"), ca: readFileSync("server-ca.pem") },
});
const oauthz = new Oauthz({
  baseUrl: "https://acme.auth.example.com",
  token: process.env.OAUTHZ_TOKEN,
  fetch: (url, init) => fetch(url, { ...init, dispatcher } as RequestInit),
});
```

## Building and testing

```bash
make sdk                       # npm ci, tests (100% coverage), build to sdk/typescript/dist
python3 scripts/gen-sdk.py     # after the API changes (make openapi runs it)
```

The unit tests use Node's own test runner and fail below 100% line, branch
and function coverage. `npm run typecheck` also checks
`test/types.test.ts`, which holds calls that must not compile (a missing
body, a wrong type, an unknown operation). The browser-test suite drives the
SDK against a running server (`ui/e2e/sdk.spec.ts`). CI checks that the
generated table matches `openapi.json`.

The package is not published to npm yet; build it with `make sdk` and
depend on the directory, or copy `dist/`.
