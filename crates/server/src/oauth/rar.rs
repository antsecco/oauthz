//! Rich Authorization Requests (RFC 9396).
//!
//! A client may ask for fine-grained permissions with `authorization_details`:
//! a JSON array of objects, each with a `type`. oauthz accepts only types the
//! tenant declares in its settings (`authorization_details_types`) and the
//! client lists in its own `authorization_details_types` (RFC 9396 §10). The
//! declaration bounds what a detail may hold: the common members of §2 and
//! §2.2, `actions` and `locations` among those declared (if any are), and the
//! type's own extra `fields`. Granted details go into the access token's
//! `authorization_details` claim and the token response (§7, §9).

use oauthz_domain::TenantSettings;
use oauthz_domain::settings::COMMON_DETAIL_FIELDS;
use oauthz_oidc::{OAuthError, OAuthErrorCode};
use serde_json::{Map, Value};

/// The most details one request may carry.
pub const MAX_DETAILS: usize = 10;
/// The longest `authorization_details` parameter, in bytes.
pub const MAX_LEN: usize = 8 * 1024;
/// The common members whose value is a list of strings (RFC 9396 §2).
const STRING_LISTS: [&str; 4] = ["locations", "actions", "datatypes", "privileges"];

fn invalid(description: impl Into<String>) -> OAuthError {
    OAuthError::new(OAuthErrorCode::InvalidAuthorizationDetails, description)
}

/// For grants whose user never sees the details (device, token exchange).
pub fn unsupported() -> OAuthError {
    invalid("authorization_details cannot be used with this grant")
}

/// Parses and checks the `authorization_details` parameter of a request by a
/// client that may use `allowed` types. Returns the details as sent.
pub fn parse(raw: &str, settings: &TenantSettings, allowed: &[String]) -> Result<Vec<Value>, OAuthError> {
    if raw.len() > MAX_LEN {
        return Err(invalid(format!("authorization_details is longer than {MAX_LEN} bytes")));
    }
    let Ok(Value::Array(details)) = serde_json::from_str::<Value>(raw) else {
        return Err(invalid("authorization_details must be a JSON array of objects"));
    };
    if details.is_empty() || details.len() > MAX_DETAILS {
        return Err(invalid(format!("authorization_details must hold 1 to {MAX_DETAILS} entries")));
    }
    for d in &details {
        let Value::Object(d) = d else { return Err(invalid("each authorization detail must be a JSON object")) };
        check(d, settings, allowed)?;
    }
    Ok(details)
}

fn check(d: &Map<String, Value>, settings: &TenantSettings, allowed: &[String]) -> Result<(), OAuthError> {
    let Some(kind) = d.get("type").and_then(Value::as_str) else {
        return Err(invalid("each authorization detail needs a string type"));
    };
    // An undeclared type and one the client may not use look alike to the
    // client: neither reveals what other clients may request.
    let decl = settings.detail_type(kind).filter(|_| allowed.iter().any(|a| a == kind));
    let Some(decl) = decl else {
        return Err(invalid(format!("authorization detail type {kind:?} is not allowed for this client")));
    };
    for (name, value) in d {
        if STRING_LISTS.contains(&name.as_str()) {
            let Some(items) = value.as_array().and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<&str>>>()) else {
                return Err(invalid(format!("{kind}: {name} must be an array of strings")));
            };
            let declared = match name.as_str() {
                "actions" => &decl.actions,
                "locations" => &decl.locations,
                _ => continue,
            };
            if let Some(bad) = items.iter().find(|i| !declared.is_empty() && !declared.iter().any(|x| x == *i)) {
                return Err(invalid(format!("{kind}: {name} entry {bad:?} is not allowed")));
            }
        } else if name == "identifier" {
            if !value.is_string() {
                return Err(invalid(format!("{kind}: identifier must be a string")));
            }
        } else if !COMMON_DETAIL_FIELDS.contains(&name.as_str()) && !decl.fields.iter().any(|f| f == name) {
            return Err(invalid(format!("{kind}: unknown member {name:?}")));
        }
    }
    Ok(())
}

/// The details a token request asks for (to narrow the grant, RFC 9396
/// §6.1): absent means all of `granted`; otherwise each must be one of
/// `granted`, exactly.
pub fn narrow(requested: Option<&str>, granted: &[Value]) -> Result<Vec<Value>, OAuthError> {
    let Some(raw) = requested else { return Ok(granted.to_vec()) };
    if raw.len() > MAX_LEN {
        return Err(invalid(format!("authorization_details is longer than {MAX_LEN} bytes")));
    }
    let Ok(Value::Array(details)) = serde_json::from_str::<Value>(raw) else {
        return Err(invalid("authorization_details must be a JSON array of objects"));
    };
    if details.is_empty() || details.iter().any(|d| !granted.contains(d)) {
        return Err(invalid("authorization_details must be a non-empty subset of the details granted"));
    }
    Ok(details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oauthz_domain::AuthorizationDetailType;
    use serde_json::json;

    fn settings() -> TenantSettings {
        TenantSettings {
            authorization_details_types: vec![
                AuthorizationDetailType {
                    kind: "payment_initiation".into(),
                    description: "Initiate payments".into(),
                    actions: vec!["initiate".into(), "status".into()],
                    locations: vec!["https://pay.example.com".into()],
                    fields: vec!["instructedAmount".into()],
                },
                AuthorizationDetailType {
                    kind: "account_information".into(),
                    description: "Read accounts".into(),
                    actions: vec![],
                    locations: vec![],
                    fields: vec![],
                },
            ],
            ..Default::default()
        }
    }

    fn err(raw: &str) -> String {
        let e = parse(raw, &settings(), &["payment_initiation".into(), "account_information".into(), "undeclared".into()]).unwrap_err();
        assert_eq!(e.error, OAuthErrorCode::InvalidAuthorizationDetails);
        e.error_description
    }

    #[test]
    fn accepts_declared_details() {
        let raw = json!([
            {"type": "payment_initiation", "actions": ["initiate"], "locations": ["https://pay.example.com"],
             "instructedAmount": {"currency": "EUR", "amount": "12.00"}, "identifier": "p-1", "datatypes": ["x"], "privileges": []},
            {"type": "account_information", "actions": ["anything"], "locations": ["https://any.example"]},
        ])
        .to_string();
        let allowed = ["payment_initiation".to_owned(), "account_information".to_owned()];
        let d = parse(&raw, &settings(), &allowed).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d[0]["instructedAmount"]["currency"], "EUR");
    }

    #[test]
    fn refuses_malformed_or_undeclared_details() {
        assert!(err(&format!("[{}]", " ".repeat(MAX_LEN))).contains("longer than"));
        assert!(err("{\"type\":\"payment_initiation\"}").contains("JSON array"));
        assert!(err("not json").contains("JSON array"));
        assert!(err("[]").contains("1 to 10"));
        assert!(err(&json!(vec![json!({"type": "account_information"}); 11]).to_string()).contains("1 to 10"));
        assert!(err("[1]").contains("JSON object"));
        assert!(err(r#"[{"actions":[]}]"#).contains("string type"));
        assert!(err(r#"[{"type":7}]"#).contains("string type"));
        // Declared but not allowed for the client, and allowed but undeclared.
        let e = parse(r#"[{"type":"account_information"}]"#, &settings(), &["payment_initiation".into()]).unwrap_err();
        assert!(e.error_description.contains("not allowed for this client"));
        assert!(err(r#"[{"type":"undeclared"}]"#).contains("not allowed for this client"));
        assert!(err(r#"[{"type":"payment_initiation","actions":"initiate"}]"#).contains("actions must be an array of strings"));
        assert!(err(r#"[{"type":"payment_initiation","datatypes":[1]}]"#).contains("datatypes must be an array of strings"));
        assert!(err(r#"[{"type":"payment_initiation","actions":["refund"]}]"#).contains("actions entry \"refund\""));
        assert!(err(r#"[{"type":"payment_initiation","locations":["https://evil.example"]}]"#).contains("locations entry"));
        assert!(err(r#"[{"type":"payment_initiation","identifier":5}]"#).contains("identifier must be a string"));
        assert!(err(r#"[{"type":"payment_initiation","creditorAccount":{}}]"#).contains("unknown member \"creditorAccount\""));
    }

    #[test]
    fn narrowing() {
        let granted = vec![json!({"type": "a"}), json!({"type": "b", "actions": ["read"]})];
        assert_eq!(narrow(None, &granted).unwrap(), granted);
        assert_eq!(narrow(Some(r#"[{"type":"b","actions":["read"]}]"#), &granted).unwrap(), vec![granted[1].clone()]);
        for bad in ["[]", r#"[{"type":"b"}]"#, r#"[{"type":"c"}]"#, "{}", "x"] {
            let e = narrow(Some(bad), &granted).unwrap_err();
            assert_eq!(e.error, OAuthErrorCode::InvalidAuthorizationDetails, "{bad}");
        }
        assert!(narrow(Some(&" ".repeat(MAX_LEN + 1)), &granted).unwrap_err().error_description.contains("longer than"));
        assert_eq!(unsupported().error, OAuthErrorCode::InvalidAuthorizationDetails);
    }
}
