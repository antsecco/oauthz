//! Checks every successful management API response the test suite sees
//! against the response schema in `openapi.json`, so the published
//! schemas cannot drift from what the server returns.
//!
//! With `OAUTHZ_RECORD_RESPONSES=<file>` the responses are also appended to
//! that file as JSON lines, which `scripts/infer-response-schemas.py` turns
//! into `openapi-responses.json` (the source of the published schemas).

use std::io::Write as _;
use std::sync::{LazyLock, Mutex};

use serde_json::Value;

static DOC: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(include_str!("../../openapi.json")).expect("openapi.json"));
static RECORD: Mutex<()> = Mutex::new(());

/// Matches a request path to a documented path template, preferring the
/// template with the fewest parameters.
fn template(path: &str) -> Option<&'static str> {
    let paths = DOC["paths"].as_object()?;
    let segs: Vec<&str> = path.split('/').collect();
    paths
        .keys()
        .filter(|t| {
            let ts: Vec<&str> = t.split('/').collect();
            ts.len() == segs.len() && ts.iter().zip(&segs).all(|(a, b)| (a.starts_with('{') && !b.is_empty()) || a == b)
        })
        .min_by_key(|t| t.matches('{').count())
        .map(String::as_str)
}

fn resolve(s: &Value) -> &Value {
    match s.get("$ref").and_then(Value::as_str).and_then(|r| r.strip_prefix("#/components/schemas/")) {
        Some(name) => &DOC["components"]["schemas"][name],
        None => s,
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        _ => true,
    }
}

fn validate(schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
    let schema = resolve(schema);
    if let Some(t) = schema.get("type") {
        let ok = match t {
            Value::String(t) => type_ok(t, v),
            Value::Array(ts) => ts.iter().filter_map(Value::as_str).any(|t| type_ok(t, v)),
            _ => true,
        };
        if !ok {
            errors.push(format!("{at}: expected {t}, got {v}"));
            return;
        }
    }
    if let Some(alts) = schema.get("anyOf").and_then(Value::as_array)
        && !alts.iter().any(|a| {
            let mut e = Vec::new();
            validate(a, v, at, &mut e);
            e.is_empty()
        })
    {
        errors.push(format!("{at}: matches none of anyOf"));
    }
    if let Value::Object(o) = v {
        for r in schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            if !o.contains_key(r) {
                errors.push(format!("{at}: missing required property {r:?}"));
            }
        }
        let props = schema.get("properties").and_then(Value::as_object);
        for (k, val) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => validate(ps, val, &format!("{at}.{k}"), errors),
                None => {
                    if let Some(ap) = schema.get("additionalProperties") {
                        if ap == &Value::Bool(false) {
                            errors.push(format!("{at}: unexpected property {k:?}"));
                        } else if ap.is_object() {
                            validate(ap, val, &format!("{at}.{k}"), errors);
                        }
                    }
                }
            }
        }
    }
    if let (Value::Array(items), Some(is)) = (v, schema.get("items")) {
        for (i, item) in items.iter().enumerate() {
            validate(is, item, &format!("{at}[{i}]"), errors);
        }
    }
}

/// Records and checks one response. Only documented `/api/v1` operations
/// with a 2xx JSON body are checked.
pub fn observe(method: &str, path: &str, status: u16, body: &[u8]) {
    let path = path.split('?').next().unwrap_or_default();
    if !path.starts_with("/api/v1/") || !(200..300).contains(&status) {
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else { return };
    let Some(t) = template(path) else { return };
    let m = method.to_ascii_lowercase();
    if let Ok(file) = std::env::var("OAUTHZ_RECORD_RESPONSES") {
        let _g = RECORD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let line = serde_json::json!({"method": m, "path": t, "status": status, "body": v});
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
            let _ = writeln!(f, "{line}");
        }
        // Recording for a new inference: do not check against the old schemas.
        return;
    }
    let Some(op) = DOC["paths"][t].get(&m) else { return };
    let Some(schema) = op["responses"][status.to_string()]["content"]["application/json"].get("schema") else {
        panic!("{method} {t} answered {status}, which openapi.json does not document");
    };
    let mut errors = Vec::new();
    validate(schema, &v, "$", &mut errors);
    assert!(errors.is_empty(), "{method} {t} ({status}) does not match openapi.json:\n  {}\nbody: {v}", errors.join("\n  "));
}
