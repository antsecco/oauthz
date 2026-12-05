//! Space-delimited scope strings (RFC 6749 §3.3).

use oauthz_logic::allow_list;

/// Parses and de-duplicates a scope string, preserving order.
/// Rejects characters outside `%x21 / %x23-5B / %x5D-7E`.
pub fn parse(s: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for tok in s.split(' ').filter(|t| !t.is_empty()) {
        if !tok.bytes().all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)) {
            return Err(format!("invalid scope token {tok:?}"));
        }
        if !out.iter().any(|o| o == tok) {
            out.push(tok.to_owned());
        }
    }
    Ok(out)
}

pub fn join(scopes: &[String]) -> String {
    scopes.join(" ")
}

/// Grants the requested scopes that the client is allowed. An empty
/// allow-list means "only the OIDC standard scopes".
pub fn grant(requested: &[String], allowed: &[String]) -> Vec<String> {
    const STANDARD: [&str; 5] = ["openid", "profile", "email", "phone", "offline_access"];
    requested
        .iter()
        .filter(|s| {
            if allowed.is_empty() { STANDARD.contains(&s.as_str()) } else { allowed.iter().any(|a| a == *s) }
        })
        .cloned()
        .collect()
}

pub fn is_subset(sub: &[String], sup: &[String]) -> bool {
    allow_list::is_subset(sub, sup, |a, b| a == b)
}

pub fn contains(scopes: &[String], s: &str) -> bool {
    scopes.iter().any(|x| x == s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_grant_subset() {
        let r = parse("openid  email openid custom").unwrap();
        assert_eq!(r, ["openid", "email", "custom"]);
        assert!(parse("a\"b").is_err());
        assert_eq!(grant(&r, &[]), ["openid", "email"]);
        assert_eq!(grant(&r, &["custom".into(), "openid".into()]), ["openid", "custom"]);
        assert!(is_subset(&r[..1], &r) && !is_subset(&r, &r[..1]));
    }
}
