//! Per-tenant / per-org UI customization with inheritance down the org tree.
//!
//! Every field is optional. The effective branding for a request is computed
//! by layering: built-in defaults ← tenant ← root org ← … ← leaf org.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Theme {
    pub primary_color: Option<String>,
    pub background_color: Option<String>,
    pub text_color: Option<String>,
    pub error_color: Option<String>,
    pub font_family: Option<String>,
    pub border_radius: Option<String>,
    /// Theme overrides when the user prefers a dark color scheme.
    pub dark: Option<Box<Theme>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Branding {
    pub display_name: Option<String>,
    pub logo_url: Option<String>,
    pub logo_dark_url: Option<String>,
    /// Destination of the displayed logo. Unset values inherit.
    pub logo_link_url: Option<String>,
    pub favicon_url: Option<String>,
    pub theme: Theme,
    /// Extra CSS appended after the built-in stylesheet.
    pub custom_css: Option<String>,
    /// i18n overrides: locale → message key → text, e.g. `en` → `login.title`.
    pub texts: BTreeMap<String, BTreeMap<String, String>>,
    /// Per-page template overrides (`login`, `register`, `mfa`, …).
    pub templates: BTreeMap<String, String>,
    /// Use a fully custom login UI hosted elsewhere (it drives the flow API).
    pub custom_login_url: Option<String>,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
    pub support_email: Option<String>,
    pub hide_powered_by: Option<bool>,
}

fn over<T: Clone>(base: &Option<T>, top: &Option<T>) -> Option<T> {
    top.clone().or_else(|| base.clone())
}

impl Theme {
    pub fn layer(&self, top: &Theme) -> Theme {
        Theme {
            primary_color: over(&self.primary_color, &top.primary_color),
            background_color: over(&self.background_color, &top.background_color),
            text_color: over(&self.text_color, &top.text_color),
            error_color: over(&self.error_color, &top.error_color),
            font_family: over(&self.font_family, &top.font_family),
            border_radius: over(&self.border_radius, &top.border_radius),
            dark: match (&self.dark, &top.dark) {
                (Some(b), Some(t)) => Some(Box::new(b.layer(t))),
                (b, t) => over(b, t),
            },
        }
    }
}

fn css_value_ok(v: &str) -> bool {
    v.len() <= 200 && !v.chars().any(|c| matches!(c, ';' | '{' | '}' | '<' | '>' | '"' | '\\') || c.is_control())
}

impl Theme {
    fn validate(&self) -> Result<(), String> {
        for (k, v) in [
            ("primary_color", &self.primary_color),
            ("background_color", &self.background_color),
            ("text_color", &self.text_color),
            ("error_color", &self.error_color),
            ("font_family", &self.font_family),
            ("border_radius", &self.border_radius),
        ] {
            if let Some(v) = v
                && !css_value_ok(v)
            {
                return Err(format!("theme.{k} contains characters not allowed in a CSS value"));
            }
        }
        if let Some(d) = &self.dark {
            d.validate()?;
        }
        Ok(())
    }
}

impl Branding {
    /// Rejects values that could inject script or markup into the hosted UI.
    pub fn validate(&self) -> Result<(), String> {
        for (k, v) in [
            ("logo_url", &self.logo_url),
            ("logo_dark_url", &self.logo_dark_url),
            ("favicon_url", &self.favicon_url),
            ("terms_url", &self.terms_url),
            ("privacy_url", &self.privacy_url),
        ] {
            if let Some(u) = v {
                let ok = u.len() <= 2048
                    && (u.starts_with("https://") || u.starts_with("http://") || (u.starts_with('/') && !u.starts_with("//")) || u.starts_with("data:image/"))
                    && !u.chars().any(|c| c.is_control() || c == '"' || c == '<' || c == '>');
                if !ok {
                    return Err(format!("{k} must be an http(s) URL, a same-origin path or a data:image URL"));
                }
            }
        }
        if let Some(u) = &self.logo_link_url {
            let safe_url = (u.starts_with("https://") || u.starts_with("http://"))
                && url::Url::parse(u).is_ok_and(|url| url.has_host() && url.username().is_empty() && url.password().is_none());
            let same_origin_path = u.starts_with('/') && !u.starts_with("//");
            if u.len() > 2048
                || !(safe_url || same_origin_path)
                || u.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '"' | '<' | '>'))
            {
                return Err("logo_link_url must be an http(s) URL or a same-origin path".into());
            }
        }
        if let Some(u) = &self.custom_login_url {
            // Users type their password into this page, so it must be served
            // over TLS (plain http only for local development), and carry no
            // fragment: oauthz appends one with the flow handle.
            // After the local host only a numeric port or a path may follow:
            // `http://localhost:80@evil.example/` has the host `evil.example`.
            let local = ["http://localhost", "http://127.0.0.1"].iter().any(|p| {
                u.strip_prefix(p).is_some_and(|r| {
                    let port = r.strip_prefix(':').map(|rest| rest.split(['/', '?']).next().unwrap_or_default());
                    match port {
                        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
                        None => r.is_empty() || r.starts_with('/'),
                    }
                })
            });
            let ok = u.len() <= 2048
                && (u.starts_with("https://") || local || (u.starts_with('/') && !u.starts_with("//")))
                && !u.contains('#')
                && !u.chars().any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '<' || c == '>' || c == '\\');
            if !ok {
                return Err("custom_login_url must be an https URL or a path on this host, without a fragment".into());
            }
        }
        if let Some(css) = &self.custom_css {
            let lower = css.to_ascii_lowercase();
            // No markup or script, and nothing that loads a resource: with
            // url()/@import, attribute selectors can leak page content (for
            // example a CSRF token) to another server. Backslash escapes are
            // refused because they can spell any of these in disguise.
            const FORBIDDEN: &[&str] = &[
                "</style",
                "<script",
                "<!--",
                "javascript:",
                "expression(",
                "url(",
                "@import",
                "image-set(",
                "image(",
                "element(",
                "src(",
                "-moz-binding",
                "behavior:",
            ];
            if css.len() > 64 * 1024 || css.contains('\\') || css.contains('\0') || FORBIDDEN.iter().any(|f| lower.contains(f)) {
                return Err("custom_css must be plain CSS (max 64 KiB, no markup, script, url(), @import, image-set() or backslash escapes)".into());
            }
        }
        if self.display_name.as_ref().is_some_and(|n| n.len() > 200) {
            return Err("display_name is too long".into());
        }
        self.theme.validate()
    }

    /// Returns `self` overridden by every field set in `top`.
    pub fn layer(&self, top: &Branding) -> Branding {
        let mut texts = self.texts.clone();
        for (locale, msgs) in &top.texts {
            texts.entry(locale.clone()).or_default().extend(msgs.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        let mut templates = self.templates.clone();
        templates.extend(top.templates.iter().map(|(k, v)| (k.clone(), v.clone())));
        // Custom CSS accumulates so that a child can add rules on top of its parent's.
        let custom_css = match (&self.custom_css, &top.custom_css) {
            (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
            (a, b) => over(a, b),
        };
        Branding {
            display_name: over(&self.display_name, &top.display_name),
            logo_url: over(&self.logo_url, &top.logo_url),
            logo_dark_url: over(&self.logo_dark_url, &top.logo_dark_url),
            logo_link_url: over(&self.logo_link_url, &top.logo_link_url),
            favicon_url: over(&self.favicon_url, &top.favicon_url),
            theme: self.theme.layer(&top.theme),
            custom_css,
            texts,
            templates,
            custom_login_url: over(&self.custom_login_url, &top.custom_login_url),
            terms_url: over(&self.terms_url, &top.terms_url),
            privacy_url: over(&self.privacy_url, &top.privacy_url),
            support_email: over(&self.support_email, &top.support_email),
            hide_powered_by: over(&self.hide_powered_by, &top.hide_powered_by),
        }
    }

    /// Effective branding for a tenant → root org → … → leaf org chain.
    pub fn resolve<'a>(chain: impl IntoIterator<Item = &'a Branding>) -> Branding {
        chain.into_iter().fold(Branding::default(), |acc, b| acc.layer(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layering() {
        let mut tenant = Branding { display_name: Some("Acme Cloud".into()), custom_css: Some("a{}".into()), ..Default::default() };
        tenant.theme.primary_color = Some("#111".into());
        tenant.theme.font_family = Some("Inter".into());
        tenant.texts.entry("en".into()).or_default().insert("login.title".into(), "Sign in".into());
        tenant.texts.entry("en".into()).or_default().insert("login.subtitle".into(), "Welcome".into());

        let mut org = Branding { logo_url: Some("https://x/logo.svg".into()), custom_css: Some("b{}".into()), ..Default::default() };
        org.theme.primary_color = Some("#e00".into());
        org.texts.entry("en".into()).or_default().insert("login.title".into(), "Sign in to EMEA".into());

        let eff = Branding::resolve([&tenant, &org]);
        assert_eq!(eff.display_name.as_deref(), Some("Acme Cloud"));
        assert_eq!(eff.logo_url.as_deref(), Some("https://x/logo.svg"));
        assert_eq!(eff.theme.primary_color.as_deref(), Some("#e00"));
        assert_eq!(eff.theme.font_family.as_deref(), Some("Inter"));
        assert_eq!(eff.custom_css.as_deref(), Some("a{}\nb{}"));
        for bad in [
            "input[value^=a]{background:url(https://evil/a)}",
            "@import 'https://evil/x.css';",
            "a{background:image-set('https://evil/x' 1x)}",
            "a{background:\\75rl(https://evil)}",
            "</style><script>",
        ] {
            let b = Branding { custom_css: Some(bad.into()), ..Default::default() };
            assert!(b.validate().is_err(), "{bad}");
        }
        assert!(Branding { custom_css: Some(".btn{border-radius:0;color:#123}".into()), ..Default::default() }.validate().is_ok());
        assert_eq!(eff.texts["en"]["login.title"], "Sign in to EMEA");
        assert_eq!(eff.texts["en"]["login.subtitle"], "Welcome");
    }

    #[test]
    fn validation() {
        let theme = |t: Theme| Branding { theme: t, ..Default::default() }.validate();
        assert!(theme(Theme { primary_color: Some("#0af".into()), border_radius: Some("4px".into()), ..Default::default() }).is_ok());
        for bad in ["red;}body{display:none", "a<b", "x\\61", "\u{7}"] {
            let e = theme(Theme { text_color: Some(bad.into()), ..Default::default() }).unwrap_err();
            assert!(e.starts_with("theme.text_color"), "{bad}: {e}");
        }
        assert!(theme(Theme { font_family: Some("x".repeat(201)), ..Default::default() }).is_err(), "too long a CSS value");
        // The dark theme is checked too.
        let dark = Theme { error_color: Some("}".into()), ..Default::default() };
        let e = theme(Theme { dark: Some(Box::new(dark)), ..Default::default() }).unwrap_err();
        assert!(e.starts_with("theme.error_color"), "{e}");

        let url = |u: &str| Branding { logo_url: Some(u.into()), ..Default::default() }.validate();
        for ok in ["https://cdn.example/logo.svg", "http://localhost/l.png", "/ui/logo.svg", "data:image/png;base64,AA"] {
            assert!(url(ok).is_ok(), "{ok}");
        }
        for bad in ["javascript:alert(1)", "//evil.example/x", "https://x/\"a", "https://x/<", &format!("https://x/{}", "a".repeat(2048))] {
            assert!(url(bad).is_err(), "{bad}");
        }
        let logo_link = |u: &str| Branding { logo_link_url: Some(u.into()), ..Default::default() }.validate();
        for good in ["/", "/store?campaign=1", "https://example.com/#home", "http://localhost:5173"] {
            assert!(logo_link(good).is_ok(), "{good}");
        }
        for bad in ["https://", "https://user@example.com", "//evil.example", r"/\evil.example", "javascript:alert(1)", "data:image/png,x", "/a b"] {
            assert!(logo_link(bad).is_err(), "{bad}");
        }
        let login = |u: &str| Branding { custom_login_url: Some(u.into()), ..Default::default() }.validate();
        for ok in [
            "https://login.example.com/signin?x=1",
            "/my-login",
            "http://localhost:5173/login",
            "http://127.0.0.1/login",
            "http://localhost",
            "http://localhost:8080?x=1",
        ] {
            assert!(login(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://login.example.com/",
            "http://localhost.evil.example/",
            "http://localhost:80@evil.example/login",
            "http://127.0.0.1:x@evil.example/",
            "http://localhost:/",
            "data:image/png;base64,AA",
            "javascript:alert(1)",
            "//evil.example/x",
            "https://login.example.com/#frag",
            "https://login.example.com/a b",
            "https://x/\\y",
            &format!("https://x/{}", "a".repeat(2048)),
        ] {
            assert_eq!(login(bad).unwrap_err(), "custom_login_url must be an https URL or a path on this host, without a fragment", "{bad}");
        }
        let long_name = Branding { display_name: Some("n".repeat(201)), ..Default::default() };
        assert_eq!(long_name.validate().unwrap_err(), "display_name is too long");
    }

    #[test]
    fn templates_layer_key_by_key() {
        let base = Branding { templates: [("a".into(), "1".into()), ("b".into(), "2".into())].into(), ..Default::default() };
        let top = Branding { templates: [("b".into(), "3".into())].into(), ..Default::default() };
        let got = base.layer(&top).templates;
        assert_eq!((got["a"].as_str(), got["b"].as_str()), ("1", "3"));
    }

    #[test]
    fn dark_themes_layer_field_by_field() {
        let base = Theme {
            dark: Some(Box::new(Theme { primary_color: Some("#111".into()), text_color: Some("#eee".into()), ..Default::default() })),
            ..Default::default()
        };
        let top = Theme { dark: Some(Box::new(Theme { primary_color: Some("#222".into()), ..Default::default() })), ..Default::default() };
        let dark = base.layer(&top).dark.unwrap();
        assert_eq!((dark.primary_color.as_deref(), dark.text_color.as_deref()), (Some("#222"), Some("#eee")));
        assert_eq!(base.layer(&Theme::default()).dark, base.dark, "a top without a dark theme keeps the base's");
    }
}
