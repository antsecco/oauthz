//! CAPTCHA verification: Google reCAPTCHA (v2 and v3), hCaptcha and
//! Cloudflare Turnstile. All four share the `siteverify` protocol.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum CaptchaConfig {
    RecaptchaV2 {
        site_key: String,
        secret: String,
    },
    RecaptchaV3 {
        site_key: String,
        secret: String,
        /// Minimum score in [0, 1]; Google suggests 0.5.
        #[serde(default = "default_score")]
        min_score: f64,
    },
    Hcaptcha {
        site_key: String,
        secret: String,
    },
    Turnstile {
        site_key: String,
        secret: String,
    },
}

fn default_score() -> f64 {
    0.5
}

impl CaptchaConfig {
    pub fn site_key(&self) -> &str {
        match self {
            Self::RecaptchaV2 { site_key, .. } | Self::RecaptchaV3 { site_key, .. } | Self::Hcaptcha { site_key, .. } | Self::Turnstile { site_key, .. } => {
                site_key
            }
        }
    }

    fn secret(&self) -> &str {
        match self {
            Self::RecaptchaV2 { secret, .. } | Self::RecaptchaV3 { secret, .. } | Self::Hcaptcha { secret, .. } | Self::Turnstile { secret, .. } => secret,
        }
    }

    pub fn default_endpoint(&self) -> &'static str {
        match self {
            Self::RecaptchaV2 { .. } | Self::RecaptchaV3 { .. } => "https://www.google.com/recaptcha/api/siteverify",
            Self::Hcaptcha { .. } => "https://api.hcaptcha.com/siteverify",
            Self::Turnstile { .. } => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        }
    }
}

#[derive(Debug, Deserialize)]
struct SiteVerify {
    success: bool,
    score: Option<f64>,
    action: Option<String>,
    hostname: Option<String>,
    #[serde(rename = "error-codes", default)]
    error_codes: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CaptchaError {
    #[error("captcha token missing")]
    Missing,
    #[error("captcha rejected: {0:?}")]
    Rejected(Vec<String>),
    #[error("captcha score {score} below {min}")]
    LowScore { score: f64, min: f64 },
    #[error("captcha action mismatch (expected {expected}, got {got:?})")]
    ActionMismatch { expected: String, got: Option<String> },
    #[error("captcha solved for another hostname ({0:?})")]
    HostnameMismatch(Option<String>),
    #[error("captcha provider unavailable: {0}")]
    Unavailable(String),
}

/// What to check besides `success`.
#[derive(Debug, Default, Clone)]
pub struct Expectation<'a> {
    pub remote_ip: Option<IpAddr>,
    /// The host the login page was served on.
    pub hostname: Option<&'a str>,
    /// reCAPTCHA v3 action (e.g. `login`, `register`).
    pub action: Option<&'a str>,
}

pub struct CaptchaVerifier {
    pub config: CaptchaConfig,
    /// Override for self-hosted/enterprise endpoints and tests.
    pub endpoint: Option<String>,
    http: reqwest::Client,
}

impl CaptchaVerifier {
    pub fn new(config: CaptchaConfig, http: reqwest::Client) -> Self {
        Self { config, endpoint: None, http }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    pub async fn verify(&self, token: &str, expect: &Expectation<'_>) -> Result<(), CaptchaError> {
        if token.trim().is_empty() {
            return Err(CaptchaError::Missing);
        }
        let mut form = vec![("secret", self.config.secret().to_owned()), ("response", token.to_owned())];
        if let Some(ip) = expect.remote_ip {
            form.push(("remoteip", ip.to_string()));
        }
        let endpoint = self.endpoint.as_deref().unwrap_or(self.config.default_endpoint());
        let res: SiteVerify = self
            .http
            .post(endpoint)
            .timeout(std::time::Duration::from_secs(10))
            .form(&form)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| CaptchaError::Unavailable(e.to_string()))?
            .json()
            .await
            .map_err(|e| CaptchaError::Unavailable(e.to_string()))?;

        if !res.success {
            return Err(CaptchaError::Rejected(res.error_codes));
        }
        if let (Some(want), got) = (expect.hostname, &res.hostname)
            && got.as_deref().is_some_and(|g| !g.eq_ignore_ascii_case(want))
        {
            return Err(CaptchaError::HostnameMismatch(got.clone()));
        }
        if let CaptchaConfig::RecaptchaV3 { min_score, .. } = &self.config {
            let score = res.score.unwrap_or(0.0);
            if score < *min_score {
                return Err(CaptchaError::LowScore { score, min: *min_score });
            }
            if let Some(want) = expect.action
                && res.action.as_deref() != Some(want)
            {
                return Err(CaptchaError::ActionMismatch { expected: want.to_owned(), got: res.action });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Form, Json, Router, routing::post};
    use std::collections::HashMap;

    async fn mock() -> String {
        // token → response
        let app = Router::new().route("/text", post(|| async { "not json" })).route(
            "/siteverify",
            post(|Form(f): Form<HashMap<String, String>>| async move {
                assert_eq!(f["secret"], "s3cret");
                Json(match f["response"].as_str() {
                    "good" => serde_json::json!({"success": true, "hostname": "login.acme.com", "score": 0.9, "action": "login"}),
                    "bot" => serde_json::json!({"success": true, "hostname": "login.acme.com", "score": 0.1, "action": "login"}),
                    "elsewhere" => serde_json::json!({"success": true, "hostname": "evil.com"}),
                    _ => serde_json::json!({"success": false, "error-codes": ["invalid-input-response"]}),
                })
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}/siteverify")
    }

    #[test]
    fn recaptcha_v3_score_defaults_to_one_half() {
        let c: CaptchaConfig = serde_json::from_str(r#"{"provider":"recaptcha_v3","site_key":"k","secret":"s"}"#).unwrap();
        assert!(matches!(c, CaptchaConfig::RecaptchaV3 { min_score, .. } if min_score == 0.5));
        let c: CaptchaConfig = serde_json::from_str(r#"{"provider":"recaptcha_v3","site_key":"k","secret":"s","min_score":0.7}"#).unwrap();
        assert!(matches!(c, CaptchaConfig::RecaptchaV3 { min_score, .. } if min_score == 0.7));
    }

    #[tokio::test]
    async fn providers() {
        let url = mock().await;
        let http = reqwest::Client::new();
        let exp = Expectation { hostname: Some("login.acme.com"), action: Some("login"), remote_ip: Some("192.0.2.7".parse().unwrap()) };

        let v3 = CaptchaVerifier::new(CaptchaConfig::RecaptchaV3 { site_key: "k".into(), secret: "s3cret".into(), min_score: 0.5 }, http.clone())
            .with_endpoint(&url);
        assert_eq!(v3.verify("good", &exp).await, Ok(()));
        assert!(matches!(v3.verify("bot", &exp).await, Err(CaptchaError::LowScore { .. })));
        let login_other = Expectation { action: Some("register"), ..exp.clone() };
        assert!(matches!(v3.verify("good", &login_other).await, Err(CaptchaError::ActionMismatch { .. })));

        let ts = CaptchaVerifier::new(CaptchaConfig::Turnstile { site_key: "k".into(), secret: "s3cret".into() }, http.clone()).with_endpoint(&url);
        assert_eq!(ts.verify("good", &exp).await, Ok(()));
        assert!(matches!(ts.verify("elsewhere", &exp).await, Err(CaptchaError::HostnameMismatch(_))));
        assert_eq!(ts.verify("nope", &exp).await, Err(CaptchaError::Rejected(vec!["invalid-input-response".into()])));
        assert_eq!(ts.verify("", &exp).await, Err(CaptchaError::Missing));

        let down = CaptchaVerifier::new(CaptchaConfig::Hcaptcha { site_key: "k".into(), secret: "s3cret".into() }, http).with_endpoint("http://127.0.0.1:9/x");
        assert!(matches!(down.verify("good", &exp).await, Err(CaptchaError::Unavailable(_))));
        let garbled = CaptchaVerifier::new(CaptchaConfig::Hcaptcha { site_key: "k".into(), secret: "s3cret".into() }, reqwest::Client::new())
            .with_endpoint(url.replace("/siteverify", "/text"));
        assert!(matches!(garbled.verify("good", &exp).await, Err(CaptchaError::Unavailable(_))), "an unreadable answer is no answer");
    }
}
