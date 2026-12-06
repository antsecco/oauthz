#!/usr/bin/env python3
"""Infers the management API's response schemas from recorded responses.

The HTTP test suite checks every successful /api/v1 response against
crates/server/openapi.json. Run with OAUTHZ_RECORD_RESPONSES set, it
records them instead; this script merges the recorded examples of each
operation into a JSON Schema and writes crates/server/openapi-responses.json,
which scripts/gen-openapi.py folds into the document:

    OAUTHZ_RECORD_RESPONSES=/tmp/r.jsonl OAUTHZ_TEST_DATABASE_URL=... \\
        cargo test -p oauthz-server --test http
    python3 scripts/infer-response-schemas.py /tmp/r.jsonl
    python3 scripts/gen-openapi.py

Review the diff: a property is `required` when every example had it.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "crates/server/openapi-responses.json"
# Free-form values: event payloads, provider configuration, claims.
FREE = {"data", "config", "claims", "context", "params", "metadata", "branding", "texts", "templates", "options", "jwks", "keys_public", "schema"}
MAX_DEPTH = 5
DATE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$")

# Responses the test suite cannot produce (a WebAuthn ceremony needs a
# real authenticator); written by hand.
MANUAL = {
    "post /api/v1/me/passkeys/{id}": {
        "status": 200,
        "schema": {
            "type": "object",
            "properties": {"id": {"type": "string"}, "recovery_codes": {"type": "array", "items": {"type": "string"}, "description": "Only with the first strong factor."}},
        },
    },
}


def rust_schema(ty):
    ty = re.sub(r"\s+", "", ty)
    for p in ("std::", "sqlx::types::", "serde_json::", "time::", "oauthz_zid::", "oauthz_domain::"):
        ty = ty.replace(p, "")
    if ty.startswith("Option<") and ty.endswith(">"):
        inner = rust_schema(ty[7:-1])
        if inner is None:
            return {"_nullable": True}
        return {**inner, "_nullable": True}
    if ty.startswith("Vec<") and ty.endswith(">"):
        inner = rust_schema(ty[4:-1])
        return {"type": "array", "items": inner or {}}
    if ty in ("String", "&str", "&'staticstr", "Url", "url::Url", "IpAddr"):
        return {"type": "string"}
    if ty == "bool":
        return {"type": "boolean"}
    if ty in ("i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize"):
        return {"type": "integer"}
    if ty in ("f32", "f64"):
        return {"type": "number"}
    if ty == "OffsetDateTime":
        return {"type": "string"}
    if re.fullmatch(r"[A-Z][A-Za-z]*Id|Zid", ty):
        return {"type": "string"}
    return None


def field_types():
    """Field name -> schema, for names typed the same in every struct."""
    seen = {}
    for crate in ("domain", "store", "server"):
        for f in (ROOT / "crates" / crate / "src").rglob("*.rs"):
            for m in re.finditer(r"struct \w+(?:<[^>]*>)?\s*\{(.*?)\n\}", f.read_text(), re.S):
                for line in m.group(1).splitlines():
                    fm = re.match(r"\s*(?:pub(?:\([a-z]+\))?\s+)?([a-z_][a-z0-9_]*)\s*:\s*(.+?),?\s*$", line)
                    if fm and not line.strip().startswith("//"):
                        seen.setdefault(fm.group(1), set()).add(fm.group(2).rstrip(","))
    out = {}
    for name, tys in seen.items():
        schemas = [rust_schema(t) for t in tys]
        if any(x is None for x in schemas):
            continue
        # Request patches wrap fields in Option: agree on the base type,
        # nullable if any struct has it optional.
        bases = {json.dumps({k: v for k, v in x.items() if k != "_nullable"}, sort_keys=True) for x in schemas}
        if len(bases) == 1:
            out[name] = {**json.loads(next(iter(bases))), **({"_nullable": True} if any(x.get("_nullable") for x in schemas) else {})}
    return out


FIELDS = {}
# Seen only as null and typed differently across structs: what they are when set.
WHEN_SET = {"dark": "object", "saml": "object"}


def refine(s, name=None):
    """Completes an inferred property from the Rust field of that name:
    nullable when the field is an Option, and the field's type when the
    examples were all null or empty arrays."""
    if not isinstance(s, dict):
        return s
    if "properties" in s:
        s["properties"] = {k: refine(v, k) for k, v in s["properties"].items()}
    if "items" in s:
        s["items"] = refine(s["items"])
    if "additionalProperties" in s and isinstance(s["additionalProperties"], dict):
        s["additionalProperties"] = refine(s["additionalProperties"])
    f = FIELDS.get(name) if name else None
    if (not f or not {k: v for k, v in f.items() if k != "_nullable"}) and types_of(s) == {"null"}:
        return {"type": [WHEN_SET.get(name, "string"), "null"]}
    if not f or s == {}:
        return s
    ts = types_of(s)
    base = {k: v for k, v in f.items() if k != "_nullable"}
    if ts == {"null"} and base:
        s = {**base}
        ts = types_of(s)
    if base.get("type") == "array" and s.get("items") == {} and base.get("items"):
        s["items"] = base["items"]
    if f.get("_nullable") and ts:
        s = with_types(s, ts | {"null"})
    return s


def types_of(s):
    t = s.get("type")
    return set(t) if isinstance(t, list) else ({t} if t else set())


def with_types(s, ts):
    ts = sorted(ts, key=lambda x: (x == "null", x))
    s = dict(s)
    s["type"] = ts[0] if len(ts) == 1 else ts
    return s


def infer(v, key=None, depth=0):
    if key in FREE:
        return {}
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "boolean"}
    if isinstance(v, int):
        return {"type": "integer"}
    if isinstance(v, float):
        return {"type": "number"}
    if isinstance(v, str):
        return {"type": "string", "format": "date-time"} if DATE.match(v) else {"type": "string"}
    if isinstance(v, list):
        items = None
        for x in v:
            s = infer(x, None, depth + 1)
            items = s if items is None else merge(items, s)
        return {"type": "array", "items": items if items is not None else {}}
    if depth >= MAX_DEPTH:
        return {"type": "object"}
    if any(":" in k or k.startswith("/") for k in v):
        vals = None
        for x in v.values():
            s = infer(x, None, depth + 1)
            vals = s if vals is None else merge(vals, s)
        return {"type": "object", "additionalProperties": vals if vals is not None else {}}
    return {"type": "object", "properties": {k: infer(x, k, depth + 1) for k, x in v.items()}, "required": sorted(v)}


def merge(a, b):
    if a == {} or b == {}:
        return {}
    ta, tb = types_of(a), types_of(b)
    ts = ta | tb
    if {"integer", "number"} <= ts:
        ts.discard("integer")
    out = {}
    if "object" in ts:
        if "additionalProperties" in a or "additionalProperties" in b:
            av, bv = a.get("additionalProperties"), b.get("additionalProperties")
            out["additionalProperties"] = merge(av, bv) if av is not None and bv is not None else (av if av is not None else bv) or {}
            if not out["additionalProperties"] and out["additionalProperties"] != {}:
                out["additionalProperties"] = {}
        else:
            pa, pb = a.get("properties"), b.get("properties")
            if pa is not None or pb is not None:
                pa, pb = pa or {}, pb or {}
                props = {}
                for k in sorted(set(pa) | set(pb)):
                    props[k] = merge(pa[k], pb[k]) if k in pa and k in pb else (pa.get(k) or pb.get(k))
                out["properties"] = props
                ra = set(a.get("required", [])) if "object" in ta else None
                rb = set(b.get("required", [])) if "object" in tb else None
                req = ra & rb if ra is not None and rb is not None else (ra if ra is not None else rb)
                if req:
                    out["required"] = sorted(req)
    if "array" in ts:
        ia, ib = a.get("items"), b.get("items")
        if ia is not None and ib is not None:
            # An empty example says nothing about the items.
            out["items"] = ib if ia == {} and "array" in ta and a.get("_empty") else merge(ia, ib)
        else:
            out["items"] = ia if ia is not None else ib
    if "string" in ts and a.get("format") == b.get("format") and a.get("format"):
        out["format"] = a["format"]
    return with_types(out, ts)


def tidy(s):
    """Drops empty `items`/`properties` noise and sorts keys."""
    if not isinstance(s, dict):
        return s
    out = {}
    for k in ("type", "format", "properties", "required", "items", "additionalProperties", "description"):
        if k in s:
            v = s[k]
            if k == "properties":
                v = {pk: tidy(pv) for pk, pv in v.items()}
            elif k in ("items", "additionalProperties"):
                v = tidy(v)
            out[k] = v
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    ops = {}
    for line in open(sys.argv[1]):
        d = json.loads(line)
        key = f"{d['method']} {d['path']}"
        s = infer(d["body"])
        if key in ops:
            prev = ops[key]
            if prev["status"] != d["status"]:
                sys.exit(f"{key}: answered both {prev['status']} and {d['status']}")
            prev["schema"] = merge(prev["schema"], s)
        else:
            ops[key] = {"status": d["status"], "schema": s}
    FIELDS.update(field_types())
    for k in ops:
        ops[k]["schema"] = tidy(refine(ops[k]["schema"]))
    ops.update(MANUAL)
    OUT.write_text(json.dumps(dict(sorted(ops.items())), indent=1, ensure_ascii=False) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(ops)} operations")


if __name__ == "__main__":
    main()
