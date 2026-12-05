//! Redirect URI registration rules and request matching.

pub use oauthz_logic::redirect::{matches, matches_any};

/// Validates a redirect URI at client registration:
/// absolute, no fragment, no userinfo; `https`, or `http` only for loopback
/// IPs (and `localhost` in development); private-use schemes (reverse-DNS
/// style, containing a dot) for native apps.
pub fn validate_registration(uri: &str, allow_http_localhost: bool) -> Result<(), String> {
    let u = url::Url::parse(uri).map_err(|e| format!("{uri}: {e}"))?;
    if u.fragment().is_some() {
        return Err(format!("{uri}: fragments are not allowed"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!("{uri}: userinfo is not allowed"));
    }
    match u.scheme() {
        "https" if u.host().is_some() => Ok(()),
        "http" if oauthz_logic::redirect::loopback_parts(uri).is_some() => Ok(()),
        "http" if allow_http_localhost && u.host_str() == Some("localhost") => Ok(()),
        "http" | "https" => Err(format!("{uri}: http is only allowed for loopback addresses")),
        s if s.contains('.') => Ok(()),
        _ => Err(format!("{uri}: custom schemes must be reverse-DNS (e.g. com.example.app:/cb)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration() {
        assert!(validate_registration("https://app.example.com/cb", false).is_ok());
        assert!(validate_registration("http://127.0.0.1/cb", false).is_ok());
        assert!(validate_registration("com.example.app:/oauth", false).is_ok());
        assert!(validate_registration("http://app.example.com/cb", false).is_err());
        assert!(validate_registration("http://localhost:3000/cb", false).is_err());
        assert!(validate_registration("http://localhost:3000/cb", true).is_ok());
        assert!(validate_registration("https://app/cb#x", false).is_err());
        assert!(validate_registration("https://u:p@app/cb", false).is_err());
        assert!(validate_registration("myapp:/cb", false).is_err());
        assert!(validate_registration("/relative", false).is_err());
    }
}
