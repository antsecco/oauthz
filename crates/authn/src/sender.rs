//! Delivery of emails and SMS (one-time codes, verification, invitations).
//!
//! Providers are configured per tenant. Besides SMTP, Twilio and the HTTP
//! APIs of well-known email services ([`api`]), an `http` provider POSTs a
//! signed JSON message to any endpoint (same signature scheme as Actions),
//! so any email/SMS vendor can be plugged in.

pub mod api;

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
    /// TLS 1.3 only (the provider is the process default: the TLS policy
    /// the server installs), the public roots and these.
    fn parameters(&self, host: &str) -> Result<lettre::transport::smtp::client::TlsParameters, SendError> {
        use lettre::transport::smtp::client::{Certificate, Identity, TlsParameters, TlsVersion};
        use rustls_pki_types::{
            CertificateDer,
            pem::{self, PemObject},
        };
        let tls = |e: lettre::transport::smtp::Error| SendError::Provider(format!("SMTP TLS: {e}"));
        let mut b = TlsParameters::builder(host.to_owned()).set_min_tls_version(TlsVersion::Tlsv13);
        if let Some(pem) = &self.roots_pem {
            b = b.add_root_certificate(Certificate::from_pem(pem).map_err(tls)?);
        }
        if let Some((cert, key)) = &self.identity {
            // lettre's rustls backend takes the certificate as DER, whatever
            // the name says: hand it the end-entity certificate of the chain.
            let leaf = CertificateDer::pem_slice_iter(cert).next().unwrap_or(Err(pem::Error::NoItemsFound));
            let leaf = leaf.map_err(|e| SendError::Provider(format!("SMTP TLS: client certificate: {e}")))?;
            b = b.identify_with(Identity::from_pem(&leaf, key).map_err(tls)?);
        }
        b.build_rustls().map_err(tls)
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

#[derive(Debug, Clone)]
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
    /// The HTTP API of a well-known service (`sendgrid`, `mailgun`, …).
    Api(api::EmailApi),
}

/// The built-in providers' configuration as stored; the services' carry
/// their own. A plain derive, not `#[serde(remote = "Self")]`: that one
/// generates never-run field checks that would count as untested code.
#[derive(Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
enum Builtin {
    Smtp { host: String, port: u16, security: SmtpSecurity, username: Option<String>, password: Option<String>, from: String },
    Http { endpoint: String, signing_key: String },
    Log,
}

impl From<Builtin> for EmailProvider {
    fn from(b: Builtin) -> Self {
        match b {
            Builtin::Smtp { host, port, security, username, password, from } => Self::Smtp { host, port, security, username, password, from },
            Builtin::Http { endpoint, signing_key } => Self::Http { endpoint, signing_key },
            Builtin::Log => Self::Log,
        }
    }
}

// The services' configurations carry their own `provider` tag; choosing by
// the tag keeps serde's errors precise ("missing field `port`").
impl Serialize for EmailProvider {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let b = match self.clone() {
            Self::Api(a) => return a.serialize(s),
            Self::Smtp { host, port, security, username, password, from } => Builtin::Smtp { host, port, security, username, password, from },
            Self::Http { endpoint, signing_key } => Builtin::Http { endpoint, signing_key },
            Self::Log => Builtin::Log,
        };
        b.serialize(s)
    }
}

impl<'de> Deserialize<'de> for EmailProvider {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let v = serde_json::Value::deserialize(d)?;
        if v.get("provider").and_then(serde_json::Value::as_str).is_some_and(|p| api::NAMES.contains(&p)) {
            api::EmailApi::deserialize(v).map(Self::Api).map_err(D::Error::custom)
        } else {
            Builtin::deserialize(v).map(Self::from).map_err(D::Error::custom)
        }
    }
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
    let bytes = body.to_string().into_bytes();
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let r = http
        .post(endpoint)
        .timeout(std::time::Duration::from_secs(15))
        .header("content-type", "application/json")
        .header("oauthz-kind", kind)
        .header(SIGNATURE_HEADER, sign(key, ts, &bytes))
        .body(bytes)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| SendError::Provider(e.to_string()))?;
    // The server's client follows no redirects, so a 3xx means nothing was
    // delivered: callers (CIBA among them) must not count it as sent.
    if !r.status().is_success() {
        return Err(SendError::Provider(format!("provider answered {}", r.status())));
    }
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
                // A build fails only without From or To, both set above.
                let email = match &msg.html {
                    Some(html) => builder.multipart(MultiPart::alternative_plain_html(msg.text.clone(), html.clone())),
                    None => builder.header(ContentType::TEXT_PLAIN).body(msg.text.clone()),
                }
                .expect("a message with From and To builds");
                use lettre::transport::smtp::client::Tls;
                let mut t = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).port(*port);
                match security {
                    SmtpSecurity::Tls => t = t.tls(Tls::Wrapper(smtp_tls.parameters(host)?)),
                    SmtpSecurity::StartTls => t = t.tls(Tls::Required(smtp_tls.parameters(host)?)),
                    SmtpSecurity::None => {}
                }
                if let (Some(u), Some(p)) = (username, password) {
                    t = t.credentials(Credentials::new(u.clone(), p.clone()));
                }
                t.build().send(email).await.map_err(smtp_failed)?;
                Ok(())
            }
            Self::Http { endpoint, signing_key } => post_signed(http, endpoint, signing_key, "email", json!(msg)).await,
            Self::Api(a) => a.send(http, msg).await,
            Self::Log => {
                tracing::info!(to = %msg.to, subject = %msg.subject, body = %msg.text, "email (log provider)");
                Ok(())
            }
        }
    }
}

/// The SMTP server, or the TLS set-up for it, failed.
fn smtp_failed(e: lettre::transport::smtp::Error) -> SendError {
    SendError::Provider(e.to_string())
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
        // A provider that cannot be reached, or a messaging service sender, is
        // reported as the provider's failure.
        let down = SmsProvider::Twilio { account_sid: "AC1".into(), auth_token: "t".into(), from: "MG1".into(), api_base: Some("http://127.0.0.1:9".into()) };
        let e = down.send(&http, &SmsMessage { to: "+14155550123".into(), text: "x".into() }).await.unwrap_err();
        assert!(matches!(e, SendError::Provider(_)), "{e:?}");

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

    #[tokio::test]
    async fn a_redirecting_http_provider_has_not_delivered() {
        let app = Router::new().fallback(post(|| async { axum::response::Redirect::temporary("https://elsewhere.example/hook") }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        // As the server's client: redirects are not followed.
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let sms = SmsProvider::Http { endpoint: format!("http://{addr}/sms"), signing_key: "k".into() };
        let e = sms.send(&http, &SmsMessage { to: "+14155550123".into(), text: "x".into() }).await.unwrap_err();
        assert!(matches!(&e, SendError::Provider(m) if m.contains("307")), "{e:?}");
        // Nor has one that cannot be reached.
        let down = SmsProvider::Http { endpoint: "http://127.0.0.1:9/sms".into(), signing_key: "k".into() };
        let e = down.send(&http, &SmsMessage { to: "+14155550123".into(), text: "x".into() }).await.unwrap_err();
        assert!(matches!(e, SendError::Provider(_)), "{e:?}");
    }

    type Mails = Arc<Mutex<Vec<String>>>;

    /// Speaks just enough SMTP on `sock`: answers every command, records
    /// each message.
    async fn smtp_session<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(sock: S, seen: Mails) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (r, mut w) = tokio::io::split(sock);
        let mut r = BufReader::new(r);
        let _ = w.write_all(b"220 mock ESMTP\r\n").await;
        let mut line = String::new();
        let (mut data, mut body) = (false, String::new());
        while r.read_line(&mut line).await.unwrap_or(0) > 0 {
            let reply: &[u8] = if data {
                if line == ".\r\n" {
                    data = false;
                    seen.lock().unwrap().push(std::mem::take(&mut body));
                    b"250 queued\r\n"
                } else {
                    body.push_str(&line);
                    b""
                }
            } else {
                match line.get(..4).unwrap_or("").to_ascii_uppercase().as_str() {
                    "EHLO" => b"250-mock\r\n250 AUTH PLAIN LOGIN\r\n",
                    "AUTH" => b"235 ok\r\n",
                    "DATA" => {
                        data = true;
                        b"354 go on\r\n"
                    }
                    "QUIT" => b"221 bye\r\n",
                    _ => b"250 ok\r\n",
                }
            };
            let _ = w.write_all(reply).await;
            let _ = w.flush().await;
            line.clear();
        }
    }

    /// A plaintext SMTP server, or an implicit-TLS one when given a config.
    async fn smtp_mock(tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>) -> (u16, Mails) {
        let seen: Mails = Arc::default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let s = seen.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = l.accept().await.unwrap();
                let (s, tls) = (s.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        Some(cfg) => {
                            if let Ok(t) = tokio_rustls::TlsAcceptor::from(cfg).accept(sock).await {
                                smtp_session(t, s).await
                            }
                        }
                        None => smtp_session(sock, s).await,
                    }
                });
            }
        });
        (port, seen)
    }

    #[tokio::test]
    async fn smtp_and_log_providers() {
        let (port, seen) = smtp_mock(None).await;
        let http = reqwest::Client::new();
        let smtp = |security, from: &str| EmailProvider::Smtp {
            host: "127.0.0.1".into(),
            port,
            security,
            username: Some("mailer".into()),
            password: Some("secret".into()),
            from: from.into(),
        };
        let msg = |to: &str, html: Option<&str>| EmailMessage { to: to.into(), subject: "Code".into(), text: "123456".into(), html: html.map(Into::into) };
        let none = SmtpTls::default();

        // Plaintext relay (development): plain and HTML messages go out.
        let plain = smtp(SmtpSecurity::None, "oauthz <no-reply@example.com>");
        plain.send(&http, &none, &msg("a@example.com", None)).await.unwrap();
        plain.send(&http, &none, &msg("b@example.com", Some("<b>123456</b>"))).await.unwrap();
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert!(seen[0].contains("To: a@example.com") && seen[0].contains("123456"), "{}", seen[0]);
            assert!(seen[1].contains("multipart/alternative") && seen[1].contains("<b>123456</b>"), "{}", seen[1]);
        }
        assert!(matches!(smtp(SmtpSecurity::None, "not an address").send(&http, &none, &msg("a@example.com", None)).await, Err(SendError::Invalid(_))));
        assert!(matches!(plain.send(&http, &none, &msg("nobody", None)).await, Err(SendError::Invalid(_))));

        // TLS modes, with the deployment's extra roots and client certificate:
        // the mock speaks neither, so the handshake fails as a provider error.
        let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls =
            SmtpTls { roots_pem: Some(ca.cert.pem().into_bytes()), identity: Some((ca.cert.pem().into_bytes(), ca.signing_key.serialize_pem().into_bytes())) };
        for security in [SmtpSecurity::Tls, SmtpSecurity::StartTls, SmtpSecurity::None] {
            let r = smtp(security, "no-reply@example.com").send(&http, &tls, &msg("a@example.com", None)).await;
            match security {
                SmtpSecurity::None => r.unwrap(),
                _ => assert!(matches!(r, Err(SendError::Provider(_))), "{security:?}: {r:?}"),
            }
        }
        let unnamed = EmailProvider::Smtp {
            host: "not a host name".into(),
            port,
            security: SmtpSecurity::Tls,
            username: None,
            password: None,
            from: "no-reply@example.com".into(),
        };
        assert!(matches!(unnamed.send(&http, &none, &msg("a@example.com", None)).await, Err(SendError::Provider(_))), "TLS needs a valid server name");
        // Unusable TLS material fails a TLS send; a plaintext relay never reads it.
        let starttls = smtp(SmtpSecurity::StartTls, "no-reply@example.com");
        let bad = SmtpTls { roots_pem: Some(b"not a certificate".to_vec()), identity: None };
        assert!(matches!(starttls.send(&http, &bad, &msg("a@example.com", None)).await, Err(SendError::Provider(_))));
        plain.send(&http, &bad, &msg("a@example.com", None)).await.unwrap();
        for identity in [(b"x".to_vec(), b"y".to_vec()), (ca.cert.pem().into_bytes(), b"no key".to_vec())] {
            let bad = SmtpTls { roots_pem: None, identity: Some(identity) };
            assert!(matches!(starttls.send(&http, &bad, &msg("a@example.com", None)).await, Err(SendError::Provider(_))));
        }

        // The log providers and the signed HTTP provider for SMS.
        EmailProvider::Log.send(&http, &none, &msg("a@example.com", None)).await.unwrap();
        let sms = SmsMessage { to: "+14155550123".into(), text: "Your code is 123456".into() };
        SmsProvider::Log.send(&http, &sms).await.unwrap();
        let (base, hooks) = mock().await;
        SmsProvider::Http { endpoint: format!("{base}/sms"), signing_key: "k".into() }.send(&http, &sms).await.unwrap();
        let hooks = hooks.lock().unwrap();
        assert_eq!(hooks[0].1.get("oauthz-kind").unwrap(), "sms");
        assert!(hooks[0].2.contains("Your code is 123456"));
    }

    /// The deployment's client certificate is presented to a relay that
    /// requires one (lettre's rustls backend wants it as DER).
    #[tokio::test]
    async fn smtp_client_certificate() {
        use tokio_rustls::rustls::{self, pki_types::PrivateKeyDer, server::WebPkiClientVerifier};
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
        let issue = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap().signed_by(&key, &ca).unwrap();
            (cert, key)
        };
        let (server_cert, server_key) = issue("127.0.0.1");
        let (client_cert, client_key) = issue("mailer.example");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert.der().clone()], PrivateKeyDer::Pkcs8(server_key.serialize_der().into()))
            .unwrap();
        let (port, seen) = smtp_mock(Some(Arc::new(cfg))).await;
        let smtp = EmailProvider::Smtp {
            host: "127.0.0.1".into(),
            port,
            security: SmtpSecurity::Tls,
            username: None,
            password: None,
            from: "no-reply@example.com".into(),
        };
        let msg = EmailMessage { to: "a@example.com".into(), subject: "Code".into(), text: "654321".into(), html: None };
        let http = reqwest::Client::new();
        let chain = format!("{}{}", client_cert.pem(), ca.pem());
        let tls = SmtpTls { roots_pem: Some(ca.pem().into_bytes()), identity: Some((chain.into_bytes(), client_key.serialize_pem().into_bytes())) };
        smtp.send(&http, &tls, &msg).await.unwrap();
        assert!(seen.lock().unwrap()[0].contains("654321"));
        // Without the certificate the relay refuses the connection.
        let anonymous = SmtpTls { roots_pem: tls.roots_pem.clone(), identity: None };
        assert!(matches!(smtp.send(&http, &anonymous, &msg).await, Err(SendError::Provider(_))));

        // A relay that offers only TLS 1.2 is refused: SMTP is TLS 1.3 only.
        let tls12 = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![server_cert.der().clone()], PrivateKeyDer::Pkcs8(server_key.serialize_der().into()))
            .unwrap();
        let (old_port, old_seen) = smtp_mock(Some(Arc::new(tls12))).await;
        let old = EmailProvider::Smtp {
            host: "127.0.0.1".into(),
            port: old_port,
            security: SmtpSecurity::Tls,
            username: None,
            password: None,
            from: "no-reply@example.com".into(),
        };
        let r = old.send(&http, &anonymous, &msg).await;
        assert!(matches!(&r, Err(SendError::Provider(e)) if e.contains("ProtocolVersion")), "{r:?}");
        assert!(old_seen.lock().unwrap().is_empty());
    }
}
