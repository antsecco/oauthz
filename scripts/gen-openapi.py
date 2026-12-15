#!/usr/bin/env python3
"""Generates crates/server/openapi.json from the management API source.

Every `.route(...)` in crates/server/src/api/*.rs (plus the impersonation
API) becomes an operation: the summary comes from the handler's doc
comment (or its name), the request body from its `Json<T>` struct, query
parameters from its `Query<T>` struct, and the success status from its
return type. Run it after changing the API; the server's test suite fails
if the committed document and the routes disagree.

    python3 scripts/gen-openapi.py
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/server/src"
OUT = ROOT / "crates/server/openapi.json"
# Response schemas inferred from the test suite's responses
# (scripts/infer-response-schemas.py); every response is checked against them.
RESPONSES = json.loads((ROOT / "crates/server/openapi-responses.json").read_text())
MISSING = []

FILES = sorted((SRC / "api").glob("*.rs")) + [SRC / "impersonation.rs"]
# Request types defined outside the handlers' files.
TYPE_SOURCES = sorted((ROOT / "crates/store/src").glob("*.rs")) + sorted((ROOT / "crates/domain/src").glob("*.rs"))
PREFIX = {"system.rs": "/system"}
TAGS = {
    "actions": "Actions",
    "analytics": "Analytics",
    "audit": "Audit",
    "authz": "Authorization",
    "domains": "Domains",
    "idps": "Identity providers",
    "keys": "Signing keys",
    "me": "Self-service",
    "members": "Organizations",
    "orgs": "Organizations",
    "principals": "Service accounts and tokens",
    "projects": "Projects and apps",
    "roles": "Roles",
    "scim_tokens": "SCIM",
    "setup_links": "Organizations",
    "system": "Platform",
    "teams": "Teams",
    "tenant": "Tenant",
    "users": "Users",
    "impersonation": "Impersonation",
}
METHODS = ("get", "post", "put", "patch", "delete")


def routes(src: str):
    """(path, method, handler) for each `.route("path", m(h).m2(h2))`."""
    i = 0
    while (i := src.find(".route(", i)) != -1:
        j = i + len(".route(")
        depth, k = 1, j
        while depth:
            depth += {"(": 1, ")": -1}.get(src[k], 0)
            k += 1
        seg = src[j : k - 1]
        path = re.match(r'\s*"([^"]+)"', seg).group(1)
        for m in re.finditer(r"(?:^|[\s.:(])(get|post|put|patch|delete)\(\s*([A-Za-z_:]+)\s*\)", seg):
            yield path, m.group(1), m.group(2).split("::")[-1]
        i = k


def handler(src: str, name: str):
    """(doc, signature) of `async fn name(...) -> ...`."""
    m = re.search(r"((?:[ \t]*///[^\n]*\n)*)[ \t]*(?:pub(?:\([a-z]+\))? )?async fn " + re.escape(name) + r"\b(.*?)\{\n", src, re.S)
    if not m:
        return "", ""
    doc = " ".join(l.strip()[3:].strip() for l in m.group(1).splitlines() if l.strip())
    return doc, m.group(2)


def struct_fields(sources: list[str], name: str):
    """Fields of `struct name { ... }`: (name, type, optional, flatten)."""
    for src in sources:
        m = re.search(r"((?:#\[[^\n]*\]\s*)*)(?:pub(?:\([a-z]+\))? )?struct " + re.escape(name) + r"\s*\{(.*?)\n\}", src, re.S)
        if m:
            break
    else:
        return None
    # `#[serde(default)]` on the struct makes every field optional.
    all_default = re.search(r"serde\([^)]*\bdefault\b", m.group(1)) is not None
    out, attrs = [], []
    for line in m.group(2).splitlines():
        line = line.strip()
        if line.startswith("#["):
            attrs.append(line)
            continue
        if line.startswith("//") or not line:
            continue
        fm = re.match(r"(?:pub(?:\([a-z]+\))? )?([a-z_][a-z0-9_]*)\s*:\s*(.+?),?$", line)
        if fm:
            a = " ".join(attrs)
            rename = re.search(r'rename\s*=\s*"([^"]+)"', a)
            ty = fm.group(2).rstrip(",")
            optional = all_default or ty.startswith("Option<") or "default" in a
            out.append((rename.group(1) if rename else fm.group(1), ty, optional, "flatten" in a))
        attrs = []
    return out


def schema(ty: str):
    ty = ty.strip()
    if ty.startswith("Option<Option<"):
        # A patch field: absent leaves the value, null clears it.
        inner = schema(ty[7:-1])
        return {**inner, "type": [inner["type"], "null"]} if isinstance(inner.get("type"), str) else inner
    if ty.startswith("Option<"):
        return schema(ty[7:-1])
    if ty.startswith("Vec<"):
        return {"type": "array", "items": schema(ty[4:-1])}
    if ty.startswith(("HashMap<", "BTreeMap<")):
        return {"type": "object", "additionalProperties": True}
    if ty in ("bool",):
        return {"type": "boolean"}
    if ty in ("i64", "i32", "u32", "u64", "usize", "u16", "u8"):
        return {"type": "integer"}
    if ty in ("f64", "f32"):
        return {"type": "number"}
    if ty in ("String", "&str", "Url", "url::Url"):
        return {"type": "string"}
    if ty == "AppListScope":
        return {"type": "string", "enum": ["tenant"]}
    if ty.endswith("Id") or ty in ("Zid", "oauthz_zid::Zid"):
        return {"type": "string", "description": f"{ty} (a zid)"}
    if ty in ("Value", "serde_json::Value"):
        return {}
    return {"description": ty}


def object_schema(sources, name, page_params=False):
    fields = struct_fields(sources, name)
    if fields is None:
        return {"type": "object", "description": name}
    props, required = {}, []
    for n, ty, optional, flatten in fields:
        if flatten:
            # `#[serde(flatten)]` puts the inner struct's fields at the top level.
            inner = object_schema(sources, ty.removeprefix("Option<").removesuffix(">"))
            props.update(inner.get("properties", {}))
            if not optional:
                required += inner.get("required", [])
            continue
        props[n] = schema(ty)
        if ty.startswith("Option<") and isinstance(props[n].get("type"), str):
            # serde reads null as None.
            props[n] = {**props[n], "type": [props[n]["type"], "null"]}
        if not optional:
            required.append(n)
    s = {"type": "object", "properties": props}
    if required:
        s["required"] = required
    return s


def query_params(sources, name):
    fields = struct_fields(sources, name) or []
    params = []
    for n, ty, optional, flatten in fields:
        if flatten and "Page" in ty:
            params += [{"$ref": "#/components/parameters/after"}, {"$ref": "#/components/parameters/limit"}]
            continue
        params.append({"name": n, "in": "query", "required": not optional, "schema": schema(ty)})
    return params


CRUD = {"list": "List {plural}", "create": "Create {one}", "get_one": "Get {one}", "get": "Get {one}", "update": "Update {one}", "remove": "Delete {one}", "delete": "Delete {one}", "revoke": "Revoke {one}"}


NAMED = {
    "check": "Check a permission (ReBAC)",
    "write": "Write or delete relation tuples",
    "add": "Add a member",
    "sessions": "List sessions",
    "identities": "List linked identities",
    "consents": "List granted consents",
    "memberships": "List the user's memberships",
    "tokens": "List personal access tokens",
    "my_tokens": "List the caller's personal access tokens",
    "assignees": "List the role's assignees",
    "assign": "Assign the role",
    "unassign": "Remove an assignee",
    "permissions": "List the permissions roles can grant",
    "members": "List team members",
    "deliveries": "Recent delivery attempts of a target",
    "verify": "Verify domain ownership (DNS TXT record)",
    "rotate": "Rotate the tenant's signing key",
    "list_sa": "List service accounts",
    "create_sa": "Create a service account",
    "get_sa": "Get a service account",
    "update_sa": "Update a service account",
    "delete_sa": "Delete a service account",
    "list_tokens": "List a service account's tokens",
    "create_token": "Create a service account token",
    "revoke_token": "Revoke a token",
    "set_roles": "Set a member's roles",
    "set_state": "Activate, suspend or deactivate a user",
    "set_password": "Set a user's password",
    "end_sessions": "End all of a user's sessions",
    "end_other_sessions": "End the caller's other sessions",
    "end_session": "End a session",
    "rotate_secret": "Rotate the client secret",
    "list_executions": "List execution rules",
    "set_execution": "Create or replace an execution rule",
    "totp_start": "Start TOTP enrollment",
    "totp_confirm": "Confirm TOTP enrollment with a code",
    "passkey_start": "Start passkey registration",
    "passkey_finish": "Finish passkey registration",
    "regenerate_recovery": "Generate new recovery codes",
    "verify_send": "Send a verification code (email or phone)",
    "verify_confirm": "Confirm a verification code",
    "change_password": "Change the caller's password",
    "unlink_identity": "Unlink a federated identity",
    "remove_credential": "Remove a credential",
    "list_credentials": "List credentials",
    "put_settings": "Replace the tenant settings",
    "get_settings": "Get the tenant settings",
    "update": "Update",
    "grant_platform": "Grant platform impersonation rights",
    "revoke_platform": "Revoke platform impersonation rights",
}


# Request bodies that need at least one of some fields, which the Rust
# types (all optional) cannot say: each entry is the alternatives.
AT_LEAST_ONE = {
    "post /api/v1/users": ["username", "email"],
}


def summary(doc: str, name: str, path: str) -> str:
    if doc:
        first = re.split(r"(?<=[.:])\s", doc)[0].rstrip(".:")
        return first[:120]
    if name in NAMED and name != "update":
        return NAMED[name]
    if name in CRUD:
        segs = [x for x in path.split("/") if x and not x.startswith("{")]
        plural = segs[-1].replace("-", " ")
        one = plural[:-1] if plural.endswith("s") else plural
        return CRUD[name].format(plural=plural, one=one)
    return name.replace("_", " ").capitalize()


def operation(file: pathlib.Path, sources, src, path, method, name):
    doc, sig = handler(src, name)
    # The handler's own file first: request type names repeat across files.
    sources = [src] + sources
    op = {"operationId": f"{file.stem}_{name}", "tags": [TAGS.get(file.stem, file.stem)], "summary": summary(doc, name, path)}
    if doc and len(doc) > len(op["summary"]) + 2:
        op["description"] = doc
    params = [{"name": p, "in": "path", "required": True, "schema": {"type": "string"}} for p in re.findall(r"\{([a-z_]+)\}", path)]
    if q := re.search(r"Query<(?:super::)?([A-Za-z_:]+)>", sig):
        qn = q.group(1).split("::")[-1]
        params += [{"$ref": "#/components/parameters/after"}, {"$ref": "#/components/parameters/limit"}] if qn == "Page" else query_params(sources, qn)
    if params:
        op["parameters"] = params
    if b := re.search(r"Json\((?:mut )?\w+\): Json<([A-Za-z_:<>]+)>", sig):
        bt = b.group(1).split("::")[-1]
        body = schema("Value") if bt == "Value" else object_schema(sources, bt)
        if alts := AT_LEAST_ONE.get(f"{method} {path}"):
            body = {**body, "anyOf": [{"required": [f], "properties": {f: {"type": "string"}}} for f in alts]}
        op["requestBody"] = {"required": True, "content": {"application/json": {"schema": body}}}
    ret = sig.split("->", 1)[1] if "->" in sig else ""
    if "StatusCode, Json" in ret or "(StatusCode, Json" in ret:
        status, desc = "201", "Created"
    elif re.search(r"Result<StatusCode\b", ret) or ret.strip().startswith("StatusCode"):
        status, desc = "204", "Done"
    else:
        status, desc = "200", "OK"
    ok = {"description": desc}
    key = f"{method} {path}"
    if key == "get /api/v1/audit/export":
        ok["content"] = {"application/x-ndjson": {"schema": {"type": "object", "description": "One audit event per line, oldest first."}}}
    elif status != "204":
        rec = RESPONSES.get(key)
        if rec is None:
            MISSING.append(key)
            schema_ = {"type": "object"}
        else:
            status = str(rec["status"])
            ok["description"] = {"200": "OK", "201": "Created"}.get(status, ok["description"])
            schema_ = rec["schema"]
        ok["content"] = {"application/json": {"schema": schema_}}
    op["responses"] = {status: ok, "default": {"$ref": "#/components/responses/Problem"}}
    if "Auth" not in sig and "auth:" not in sig:
        op["security"] = []
    return op


def main():
    sources = [f.read_text() for f in FILES]
    types = sources + [f.read_text() for f in TYPE_SOURCES]
    paths = {}
    for f, src in zip(FILES, sources):
        if f.name == "impersonation.rs":
            src_routes = src[src.index("pub fn api_router") :]
            src_routes = src_routes[: src_routes.index("\n}\n")]
        else:
            src_routes = src
        for path, method, name in routes(src_routes):
            full = "/api/v1" + PREFIX.get(f.name, "") + path
            paths.setdefault(full, {})[method] = operation(f, types, src, full, method, name)
    # Public endpoints outside the api module.
    paths["/api/v1/context"] = {"get": {"operationId": "context", "tags": ["Discovery"], "summary": "The tenant, org and issuer serving this host", "security": [], "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}}
    paths["/api/v1/branding"] = {"get": {"operationId": "branding", "tags": ["Discovery"], "summary": "Public branding of the tenant (login page)", "security": [], "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}}
    paths["/api/v1/openapi.json"] = {"get": {"operationId": "openapi", "tags": ["Discovery"], "summary": "This document", "security": [], "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}}
    doc = {
        "openapi": "3.1.0",
        "info": {
            "title": "oauthz management API",
            "version": "1",
            "description": (
                "Management API of an oauthz tenant, served on every tenant host under /api/v1. "
                "Errors are RFC 9457 problem details; the machine-readable code is the last segment of `type`. "
                "List endpoints page with `after`/`limit` and return `next` (null on the last page). "
                "OAuth 2.0 / OpenID Connect endpoints are described by /.well-known/openid-configuration. "
                "Generated from the router by scripts/gen-openapi.py: request schemas come from the handlers' request "
                "types; response schemas are inferred from the test suite's responses and every response the suite "
                "sees is checked against them."
            ),
        },
        "servers": [{"url": "/", "description": "The tenant host"}],
        "security": [{"bearer": []}, {"dpop": []}, {"session": [], "csrf": []}],
        "tags": [{"name": t} for t in sorted(set(TAGS.values()) | {"Discovery"})],
        "paths": dict(sorted(paths.items())),
        "components": {
            "securitySchemes": {
                "bearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "A personal or service-account access token (oaz_pat_…), or an OAuth access token with the oauthz:api scope.",
                },
                "dpop": {
                    "type": "http",
                    "scheme": "DPoP",
                    "description": "A DPoP-bound OAuth access token (RFC 9449) with a `DPoP` proof header for this request (htm, htu, ath).",
                },
                "session": {"type": "apiKey", "in": "cookie", "name": "__Host-oauthz_session", "description": "The hosted UI's session cookie."},
                "csrf": {"type": "apiKey", "in": "header", "name": "X-OAuthz-CSRF", "description": "Required (any value) with cookie authentication."},
            },
            "parameters": {
                "after": {"name": "after", "in": "query", "required": False, "schema": {"type": "string"}, "description": "Cursor: the `next` value of the previous page."},
                "limit": {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100}},
            },
            "schemas": {
                "Problem": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "description": "URI ending in the error code, e.g. …/forbidden"},
                        "title": {"type": "string"},
                        "status": {"type": "integer"},
                        "detail": {"type": "string"},
                    },
                }
            },
            "responses": {"Problem": {"description": "Error", "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}}}},
        },
    }
    if MISSING:
        sys.exit("no recorded response schema for: " + ", ".join(MISSING) + " (see scripts/infer-response-schemas.py)")
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text() != text:
            sys.exit("openapi.json is out of date: run python3 scripts/gen-openapi.py")
        return
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}: {sum(len(v) for v in paths.values())} operations")


if __name__ == "__main__":
    main()
