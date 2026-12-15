#!/usr/bin/env python3
"""Generates the TypeScript SDK's operation table from crates/server/openapi.json.

Writes sdk/typescript/src/operations.ts: one entry per management API
operation, named after its operationId in camelCase, with the types of its
path and query parameters, request body and success response, and the
method and path the client calls. The client (sdk/typescript/src/client.ts)
is hand-written and turns the table into typed methods. Run it after
regenerating openapi.json; `--check` fails when the committed file is stale.

    python3 scripts/gen-sdk.py [--check]
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "crates/server/openapi.json"
OUT = ROOT / "sdk/typescript/src/operations.ts"
METHODS = ("get", "post", "put", "patch", "delete")
IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
# Argument members the client reserves next to the path parameters.
RESERVED = {"query", "body"}


def camel(op_id: str) -> str:
    head, *rest = op_id.split("_")
    return head + "".join(p[:1].upper() + p[1:] for p in rest)


def key(name: str) -> str:
    return name if IDENT.match(name) else json.dumps(name)


def doc(text: str | None, indent: str) -> str:
    if not text:
        return ""
    return f"{indent}/** {text.replace('*/', '* /')} */\n"


def ts(schema, spec, indent: str = "") -> str:
    """The TypeScript type of a JSON Schema (the subset openapi.json uses)."""
    if not isinstance(schema, dict):
        return "unknown"
    if "$ref" in schema:
        return schema["$ref"].rsplit("/", 1)[-1]
    if "enum" in schema:
        return " | ".join(json.dumps(v) for v in schema["enum"])
    props = schema.get("properties")
    if props and "anyOf" in schema:
        # An object that needs at least one of some fields: one variant per
        # field, with that field required and not null.
        base = set(schema.get("required", []))
        variants = []
        for alt in schema["anyOf"]:
            merged = {**props, **alt.get("properties", {})}
            variants.append(obj(merged, base | set(alt.get("required", [])), spec, indent))
        return " | ".join(variants)
    for combo, sep in (("oneOf", " | "), ("anyOf", " | "), ("allOf", " & ")):
        if combo in schema:
            return sep.join(f"({ts(s, spec, indent)})" for s in schema[combo])
    kind = schema.get("type")
    if isinstance(kind, list):
        return " | ".join(ts({**schema, "type": k}, spec, indent) for k in kind)
    if kind == "null":
        return "null"
    if kind == "string":
        return "string"
    if kind in ("integer", "number"):
        return "number"
    if kind == "boolean":
        return "boolean"
    if kind == "array":
        item = ts(schema.get("items"), spec, indent)
        return f"Array<{item}>"
    if kind == "object" or "properties" in schema:
        props = schema.get("properties")
        if not props:
            extra = schema.get("additionalProperties")
            value = ts(extra, spec, indent) if isinstance(extra, dict) else "unknown"
            return f"Record<string, {value}>"
        return obj(props, set(schema.get("required", [])), spec, indent)
    return "unknown"


def obj(props: dict, required: set, spec, indent: str) -> str:
    inner = indent + "  "
    lines = ["{"]
    for name in sorted(props):
        s = props[name]
        opt = "" if name in required else "?"
        lines.append(doc(s.get("description") if isinstance(s, dict) else None, inner) + f"{inner}{key(name)}{opt}: {ts(s, spec, inner)};")
    lines.append(f"{indent}}}")
    return "\n".join(line for line in lines)


def param(p, spec):
    if "$ref" in p:
        name = p["$ref"].rsplit("/", 1)[-1]
        return spec["components"]["parameters"][name]
    return p


def success(op):
    """(status, response object) of the operation's success response."""
    codes = sorted(c for c in op["responses"] if c.startswith("2"))
    if len(codes) != 1:
        raise SystemExit(f"{op['operationId']}: expected one success response, found {codes}")
    return codes[0], op["responses"][codes[0]]


def operation(path: str, method: str, op, spec) -> tuple[str, str]:
    name = camel(op["operationId"])
    params = [param(p, spec) for p in op.get("parameters", [])]
    path_params = [p for p in params if p["in"] == "path"]
    query = [p for p in params if p["in"] == "query"]
    for p in params:
        if p["in"] not in ("path", "query"):
            raise SystemExit(f"{name}: {p['in']} parameters are not supported")
    for p in path_params:
        if p["name"] in RESERVED:
            raise SystemExit(f"{name}: path parameter {p['name']!r} clashes with the client's arguments")
    if sorted(p["name"] for p in path_params) != sorted(re.findall(r"\{([^}]+)\}", path)):
        raise SystemExit(f"{name}: path parameters do not match {path}")

    args = []
    needed = False
    for p in path_params:
        args.append(doc(p.get("description"), "      ") + f"      {key(p['name'])}: string;")
        needed = True
    if query:
        props = {p["name"]: {**p.get("schema", {}), **({"description": p["description"]} if p.get("description") else {})} for p in query}
        req = {p["name"] for p in query if p.get("required")}
        opt = "" if req else "?"
        needed = needed or bool(req)
        args.append(f"      query{opt}: {obj(props, req, spec, '      ')};")
    body = op.get("requestBody")
    if body:
        schema = body["content"]["application/json"]["schema"]
        opt = "" if body.get("required") else "?"
        needed = needed or bool(body.get("required"))
        args.append(f"      body{opt}: {ts(schema, spec, '      ')};")

    status, resp = success(op)
    content = resp.get("content") or {}
    if "application/json" in content:
        response, kind = ts(content["application/json"].get("schema"), spec, "    "), "json"
    elif content:
        response, kind = "string", "text"
    else:
        response, kind = "void", "none"

    summary = f"{op.get('summary', name)} ({method.upper()} {path})"
    typed = (
        doc(summary, "  ")
        + f"  {name}: {{\n"
        + ("    args: {\n" + "".join(a + "\n" for a in args) + "    };\n" if args else "    args: {};\n")
        + f"    required: {'true' if needed else 'false'};\n"
        + f"    response: {response};\n"
        + "  };\n"
    )
    table = f"  {name}: {{ method: {json.dumps(method.upper())}, path: {json.dumps(path)}, status: {status}, response: {json.dumps(kind)} }},\n"
    return typed, table


def generate() -> str:
    spec = json.loads(SPEC.read_text())
    typed, table, seen = [], [], set()
    for path in sorted(spec["paths"]):
        for method in METHODS:
            op = spec["paths"][path].get(method)
            if not op:
                continue
            name = camel(op["operationId"])
            if name in seen:
                raise SystemExit(f"duplicate operation name {name}")
            seen.add(name)
            t, r = operation(path, method, op, spec)
            typed.append(t)
            table.append(r)
    schemas = "".join(
        doc(s.get("description"), "") + f"export type {name} = {ts(s, spec)};\n\n" for name, s in sorted(spec["components"].get("schemas", {}).items())
    )
    return (
        "// Generated by scripts/gen-sdk.py from crates/server/openapi.json. Do not edit.\n"
        f"// oauthz management API {spec['info']['version']}\n\n"
        + schemas
        + "/** Each management API operation: its arguments, whether any are required, and its success response. */\n"
        + "export interface Operations {\n"
        + "".join(typed)
        + "}\n\n"
        + 'export type ResponseKind = "json" | "text" | "none";\n\n'
        + "/** How each operation is called. */\n"
        + "export const operations: { readonly [K in keyof Operations]: { method: string; path: string; status: number; response: ResponseKind } } = {\n"
        + "".join(table)
        + "};\n"
    )


def main() -> None:
    out = generate()
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != out:
            sys.exit(f"{OUT.relative_to(ROOT)} is out of date: run python3 scripts/gen-sdk.py")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(out)


if __name__ == "__main__":
    main()
