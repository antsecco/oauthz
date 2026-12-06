//! Delivery of emails and SMS (one-time codes, verification, invitations).
//!
//! Providers are configured per tenant. Besides SMTP and Twilio, an `http`
//! provider POSTs a signed JSON message to any endpoint (same signature
//! scheme as Actions), so any email/SMS vendor can be plugged in.

use lettre::message::{MultiPart, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use oauthz_domain::webhook::{SIGNATURE_HEADER, sign};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// TLS for SMTP connections beyond the public roots: the deployment's extra
/// trusted CAs and the client certificate it presents (`OAUTHZ_CLIENT_*`).
#[derive(Debug, Clone, Default)]
pub struct SmtpTls {
    /// PEM bundle of extra root certificates.
    pub roots_pem: Option<Vec<u8>>,
    /// PEM certificate chain and private key.
    pub identity: Option<(Vec<u8>, Vec<u8>)>,
}

impl SmtpTls {
    fn parameters(&self, host: &str) -> Result<Option<lettre::transport::smtp::client::TlsParameters>, SendError> {
        use lettre::transport::smtp::client::{Certificate, Identity, TlsParameters};
        if self.roots_pem.is_none() && self.identity.is_none() {
            return Ok(None);
        }
        let tls = |e: lettre::transport::smtp::Error| SendError::Provider(format!("SMTP TLS: {e}"));
        let mut b = TlsParameters::builder(host.to_owned());
        if let Some(pem) = &self.roots_pem {
            b = b.add_root_certificate(Certificate::from_pem(pem).map_err(tls)?);
        }
        if let Some((cert, key)) = &self.identity {
            b = b.identify_with(Identity::from_pem(cert, key).map_err(tls)?);
        }
        b.build_rustls().map(Some).map_err(tls)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmsMessage {
    pub to: String,
    pub text: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("invalid message: {0}")]
    Invalid(String),
    #[error("provider error: {0}")]
    Provider(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Implicit TLS (port 465).
    Tls,
    /// STARTTLS (port 587).
    StartTls,
    /// Plaintext; only for local development relays.
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum EmailProvider {
    Smtp {
        host: String,
        port: u16,
        security: SmtpSecurity,
        username: Option<String>,
        password: Option<String>,
        from: String,
    },
    Http {
        endpoint: String,
        signing_key: String,
    },
    /// Logs messages instead of sending them (development only).
    Log,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum SmsProvider {
    Twilio {
        account_sid: String,
        auth_token: String,
        /// Sender number, or a Messaging Service SID (`MG…`).
        from: String,
        /// Override for tests.
        #[serde(default)]
        api_base: Option<String>,
    },
    Http {
        endpoint: String,
        signing_key: String,
    },
    Log,
}

async fn post_signed(http: &reqwest::Client, endpoint: &str, key: &str, kind: &str, body: serde_json::Value) -> Result<(), SendError> {
    let bytes = serde_json::to_vec(&body).map_err(|e| SendError::Invalid(e.to_string()))?;
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    http.post(endpoint)
        .timeout(std::time::Duration::from_secs(15))
        .header("content-type", "application/json")
        .header("oauthz-kind", kind)
        .header(SIGNATURE_HEADER, sign(key, ts, &bytes))
        .body(bytes)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| SendError::Provider(e.to_string()))?;
    Ok(())
}

impl EmailProvider {
    pub async fn send(&self, http: &reqwest::Client, smtp_tls: &SmtpTls, msg: &EmailMessage) -> Result<(), SendError> {
        match self {
            Self::Smtp { host, port, security, username, password, from } => {
                let builder = Message::builder()
                    .from(from.parse().map_err(|e| SendError::Invalid(format!("from: {e}")))?)
                    .to(msg.to.parse().map_err(|e| SendError::Invalid(format!("to: {e}")))?)
                    .subject(&msg.subject);
                let email = match &msg.html {
                    Some(html) => builder.multipart(MultiPart::alternative_plain_html(msg.text.clone(), html.clone())),
                    None => builder.header(ContentType::TEXT_PLAIN).body(msg.text.clone()),
                }
                .map_err(|e| SendError::Invalid(e.to_string()))?;
                let mut t = match security {
                    SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host),
                    SmtpSecurity::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host),
                    SmtpSecurity::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)),
                }
                .map_err(|e| SendError::Provider(e.to_string()))?
                .port(*port);
                if let Some(p) = smtp_tls.parameters(host)? {
                    use lettre::transport::smtp::client::Tls;
                    match security {
                        SmtpSecurity::Tls => t = t.tls(Tls::Wrapper(p)),
                        SmtpSecurity::StartTls => t = t.tls(Tls::Required(p)),
                        SmtpSecurity::None => {}
                    }
                }
                if let (Some(u), Some(p)) = (username, password) {
                    t = t.credentials(Credentials::new(u.clone(), p.clone()));
                }
                t.build().send(email).await.map_err(|e| SendError::Provider(e.to_string()))?;
                Ok(())
            }
            Self::Http { endpoint, signing_key } => post_signed(http, endpoint, signing_key, "email", json!(msg)).await,
            Self::Log => {
                tracing::info!(to = %msg.to, subject = %msg.subject, body = %msg.text, "email (log provider)");
                Ok(())
            }
        }
    }
}

impl SmsProvider {
    pub async fn send(&self, http: &reqwest::Client, msg: &SmsMessage) -> Result<(), SendError> {
        if !msg.to.starts_with('+') || msg.to.len() < 8 || !msg.to[1..].bytes().all(|b| b.is_ascii_digit()) {
            return Err(SendError::Invalid("phone number must be E.164 (e.g. +14155550123)".into()));
        }
        match self {
            Self::Twilio { account_sid, auth_token, from, api_base } => {
                let base = api_base.as_deref().unwrap_or("https://api.twilio.com");
                let url = format!("{base}/2010-04-01/Accounts/{account_sid}/Messages.json");
                let sender_key = if from.starts_with("MG") { "MessagingServiceSid" } else { "From" };
                http.post(url)
                    .timeout(std::time::Duration::from_secs(15))
                    .basic_auth(account_sid, Some(auth_token))
                    .form(&[("To", msg.to.as_str()), (sender_key, from.as_str()), ("Body", msg.text.as_str())])
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .map_err(|e| SendError::Provider(e.to_string()))?;
                Ok(())
            }
            Self::Http { endpoint, signing_key } => post_signed(http, endpoint, signing_key, "sms", json!(msg)).await,
            Self::Log => {
                tracing::info!(to = %msg.to, body = %msg.text, "sms (log provider)");
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::HeaderMap, routing::post};
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;

    async fn mock() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s = seen.clone();
        let app = Router::new().fallback(post(move |uri: axum::http::Uri, h: HeaderMap, body: String| {
            let s = s.clone();
            async move {
                s.lock().unwrap().push((uri.path().to_owned(), h, body));
                "{}"
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    #[tokio::test]
    async fn twilio_and_http() {
        let (base, seen) = mock().await;
        let http = reqwest::Client::new();
        let tw = SmsProvider::Twilio { account_sid: "AC1".into(), auth_token: "t".into(), from: "+15550001".into(), api_base: Some(base.clone()) };
        tw.send(&http, &SmsMessage { to: "+14155550123".into(), text: "Your code is 123456".into() }).await.unwrap();
        assert!(tw.send(&http, &SmsMessage { to: "4155550123".into(), text: "x".into() }).await.is_err());

        let em = EmailProvider::Http { endpoint: format!("{base}/email"), signing_key: "k".into() };
        em.send(&http, &SmtpTls::default(), &EmailMessage { to: "a@b.c".into(), subject: "Code".into(), text: "123456".into(), html: None }).await.unwrap();

        let seen = seen.lock().unwrap();
        let (path, h, body) = &seen[0];
        assert_eq!(path, "/2010-04-01/Accounts/AC1/Messages.json");
        assert!(h.get("authorization").unwrap().to_str().unwrap().starts_with("Basic "));
        assert!(body.contains("To=%2B14155550123") && body.contains("From=%2B15550001"));
        let (_, h, body) = &seen[1];
        let sig = h.get("oauthz-signature").unwrap().to_str().unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        oauthz_domain::webhook::verify(sig, "k", body.as_bytes(), now, 60).unwrap();
    }
}
