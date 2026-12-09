//! Email delivery through the HTTP APIs of well-known services, so a
//! tenant configures one with an API key and a sender address instead of
//! SMTP host, port and credentials.

use hmac::{Hmac, Mac};
use lettre::message::Mailbox;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{EmailMessage, SendError};

/// The data centre of a service with separate US and EU APIs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    #[default]
    Us,
    Eu,
}

/// The `provider` names (and aliases) of [`EmailApi`].
pub const NAMES: [&str; 11] = ["sendgrid", "mailgun", "postmark", "ses", "resend", "brevo", "sendinblue", "sparkpost", "mailjet", "mandrill", "mailchimp"];

/// An email service reached over its HTTP API. Every variant takes an
/// optional `api_base` (scheme and host, e.g. a regional endpoint or a
/// test server) in place of the service's own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum EmailApi {
    /// Twilio SendGrid (`/v3/mail/send`).
    Sendgrid {
        api_key: String,
        from: String,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Mailgun (`/v3/{domain}/messages`), in the US or EU region.
    Mailgun {
        api_key: String,
        /// The sending domain configured in Mailgun.
        domain: String,
        from: String,
        #[serde(default)]
        region: Region,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Postmark (`/email`).
    Postmark {
        server_token: String,
        from: String,
        /// The message stream (default `outbound`).
        #[serde(default)]
        message_stream: Option<String>,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Amazon SES (API v2 `SendEmail`, signed with AWS Signature Version 4).
    Ses {
        /// AWS region, e.g. `eu-west-1`.
        region: String,
        access_key_id: String,
        secret_access_key: String,
        from: String,
        #[serde(default)]
        configuration_set: Option<String>,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Resend (`/emails`).
    Resend {
        api_key: String,
        from: String,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Brevo, formerly Sendinblue (`/v3/smtp/email`).
    #[serde(alias = "sendinblue")]
    Brevo {
        api_key: String,
        from: String,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// SparkPost (`/api/v1/transmissions`), in the US or EU region.
    Sparkpost {
        api_key: String,
        from: String,
        #[serde(default)]
        region: Region,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Mailjet (`/v3.1/send`).
    Mailjet {
        api_key: String,
        secret_key: String,
        from: String,
        #[serde(default)]
        api_base: Option<String>,
    },
    /// Mailchimp Transactional, formerly Mandrill (`/api/1.0/messages/send`).
    #[serde(alias = "mailchimp")]
    Mandrill {
        api_key: String,
        from: String,
        #[serde(default)]
        api_base: Option<String>,
    },
}

fn mailbox(field: &str, v: &str) -> Result<Mailbox, SendError> {
    v.parse().map_err(|e| SendError::Invalid(format!("{field}: {e}")))
}

/// `[{"email": …, "name": …}]`-style address object (name only when set).
fn address(m: &Mailbox, email: &str, name: &str) -> Value {
    let mut o = serde_json::Map::new();
    o.insert(email.into(), json!(m.email.to_string()));
    if let Some(n) = &m.name {
        o.insert(name.into(), json!(n));
    }
    Value::Object(o)
}

/// A host name label list such as an AWS region or a Mailgun domain:
/// it goes into a URL, so only DNS characters pass.
fn dns_name(field: &str, v: &str) -> Result<(), SendError> {
    let ok = !v.is_empty() && v.len() <= 253 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if ok { Ok(()) } else { Err(SendError::Invalid(format!("{field} must be a DNS name"))) }
}

impl EmailApi {
    /// The scheme and host requests go to.
    pub fn base(&self) -> Result<String, SendError> {
        let (custom, default) = match self {
            Self::Sendgrid { api_base, .. } => (api_base, "https://api.sendgrid.com".to_owned()),
            Self::Mailgun { api_base, region, .. } => {
                (api_base, if *region == Region::Eu { "https://api.eu.mailgun.net" } else { "https://api.mailgun.net" }.to_owned())
            }
            Self::Postmark { api_base, .. } => (api_base, "https://api.postmarkapp.com".to_owned()),
            Self::Ses { api_base, region, .. } => {
                dns_name("region", region)?;
                (api_base, format!("https://email.{region}.amazonaws.com"))
            }
            Self::Resend { api_base, .. } => (api_base, "https://api.resend.com".to_owned()),
            Self::Brevo { api_base, .. } => (api_base, "https://api.brevo.com".to_owned()),
            Self::Sparkpost { api_base, region, .. } => {
                (api_base, if *region == Region::Eu { "https://api.eu.sparkpost.com" } else { "https://api.sparkpost.com" }.to_owned())
            }
            Self::Mailjet { api_base, .. } => (api_base, "https://api.mailjet.com".to_owned()),
            Self::Mandrill { api_base, .. } => (api_base, "https://mandrillapp.com".to_owned()),
        };
        Ok(custom.clone().unwrap_or(default).trim_end_matches('/').to_owned())
    }

    /// The URL a message is posted to.
    pub fn url(&self) -> Result<String, SendError> {
        let base = self.base()?;
        let path = match self {
            Self::Sendgrid { .. } => "/v3/mail/send".to_owned(),
            Self::Mailgun { domain, .. } => {
                dns_name("domain", domain)?;
                format!("/v3/{domain}/messages")
            }
            Self::Postmark { .. } => "/email".to_owned(),
            Self::Ses { .. } => "/v2/email/outbound-emails".to_owned(),
            Self::Resend { .. } => "/emails".to_owned(),
            Self::Brevo { .. } => "/v3/smtp/email".to_owned(),
            Self::Sparkpost { .. } => "/api/v1/transmissions".to_owned(),
            Self::Mailjet { .. } => "/v3.1/send".to_owned(),
            Self::Mandrill { .. } => "/api/1.0/messages/send".to_owned(),
        };
        Ok(format!("{base}{path}"))
    }

    fn from(&self) -> &str {
        match self {
            Self::Sendgrid { from, .. }
            | Self::Mailgun { from, .. }
            | Self::Postmark { from, .. }
            | Self::Ses { from, .. }
            | Self::Resend { from, .. }
            | Self::Brevo { from, .. }
            | Self::Sparkpost { from, .. }
            | Self::Mailjet { from, .. }
            | Self::Mandrill { from, .. } => from,
        }
    }

    /// The request that sends `msg`, signed or authenticated as the
    /// service expects.
    pub fn request(&self, http: &reqwest::Client, msg: &EmailMessage) -> Result<reqwest::RequestBuilder, SendError> {
        let from = mailbox("from", self.from())?;
        let to = mailbox("to", &msg.to)?;
        let url = self.url()?;
        let html = msg.html.as_deref();
        let req = http.post(&url).timeout(std::time::Duration::from_secs(15));
        Ok(match self {
            Self::Sendgrid { api_key, .. } => {
                let mut content = vec![json!({"type": "text/plain", "value": msg.text})];
                content.extend(html.map(|h| json!({"type": "text/html", "value": h})));
                req.bearer_auth(api_key).json(&json!({
                    "personalizations": [{"to": [address(&to, "email", "name")]}],
                    "from": address(&from, "email", "name"),
                    "subject": msg.subject,
                    "content": content,
                }))
            }
            Self::Mailgun { api_key, .. } => {
                let mut form = vec![("from", from.to_string()), ("to", to.to_string()), ("subject", msg.subject.clone()), ("text", msg.text.clone())];
                form.extend(html.map(|h| ("html", h.to_owned())));
                req.basic_auth("api", Some(api_key)).form(&form)
            }
            Self::Postmark { server_token, message_stream, .. } => req.header("x-postmark-server-token", server_token).json(&json!({
                "From": from.to_string(),
                "To": to.to_string(),
                "Subject": msg.subject,
                "TextBody": msg.text,
                "HtmlBody": html,
                "MessageStream": message_stream.as_deref().unwrap_or("outbound"),
            })),
            Self::Ses { region, access_key_id, secret_access_key, configuration_set, .. } => {
                let mut body = Some(json!({"Text": {"Data": msg.text, "Charset": "UTF-8"}}));
                if let (Some(h), Some(Value::Object(b))) = (html, body.as_mut()) {
                    b.insert("Html".into(), json!({"Data": h, "Charset": "UTF-8"}));
                }
                let mut payload = json!({
                    "FromEmailAddress": from.to_string(),
                    "Destination": {"ToAddresses": [to.to_string()]},
                    "Content": {"Simple": {"Subject": {"Data": msg.subject, "Charset": "UTF-8"}, "Body": body}},
                });
                if let Some(c) = configuration_set {
                    payload["ConfigurationSetName"] = json!(c);
                }
                let bytes = payload.to_string().into_bytes();
                let u = url::Url::parse(&url).map_err(|e| SendError::Invalid(format!("api_base: {e}")))?;
                // The Host header reqwest sends: the port only when not the default.
                let host = u.host_str().unwrap_or_default();
                let host = u.port().map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"));
                let n = time::OffsetDateTime::now_utc();
                let amz_date = format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", n.year(), u8::from(n.month()), n.day(), n.hour(), n.minute(), n.second());
                let headers = [("content-type", "application/json"), ("host", host.as_str()), ("x-amz-date", amz_date.as_str())];
                let auth =
                    sigv4(&Sigv4 { method: "POST", path: u.path(), headers: &headers, body: &bytes, region, service: "ses", access_key_id, secret_access_key });
                req.header("content-type", "application/json").header("x-amz-date", &amz_date).header("authorization", auth).body(bytes)
            }
            Self::Resend { api_key, .. } => req
                .bearer_auth(api_key)
                .json(&json!({"from": from.to_string(), "to": [to.to_string()], "subject": msg.subject, "text": msg.text, "html": html})),
            Self::Brevo { api_key, .. } => req.header("api-key", api_key).json(&json!({
                "sender": address(&from, "email", "name"),
                "to": [address(&to, "email", "name")],
                "subject": msg.subject,
                "textContent": msg.text,
                "htmlContent": html,
            })),
            Self::Sparkpost { api_key, .. } => req.header("authorization", api_key).json(&json!({
                "content": {"from": address(&from, "email", "name"), "subject": msg.subject, "text": msg.text, "html": html},
                "recipients": [{"address": address(&to, "email", "name")}],
            })),
            Self::Mailjet { api_key, secret_key, .. } => req.basic_auth(api_key, Some(secret_key)).json(&json!({
                "Messages": [{
                    "From": address(&from, "Email", "Name"),
                    "To": [address(&to, "Email", "Name")],
                    "Subject": msg.subject,
                    "TextPart": msg.text,
                    "HTMLPart": html,
                }],
            })),
            Self::Mandrill { api_key, .. } => {
                let mut message = json!({"from_email": from.email.to_string(), "to": [address(&to, "email", "name")], "subject": msg.subject, "text": msg.text, "html": html});
                if let Some(n) = &from.name {
                    message["from_name"] = json!(n);
                }
                req.json(&json!({"key": api_key, "message": message}))
            }
        })
    }

    pub async fn send(&self, http: &reqwest::Client, msg: &EmailMessage) -> Result<(), SendError> {
        let r = self.request(http, msg)?.send().await.map_err(|e| SendError::Provider(e.to_string()))?;
        let status = r.status();
        if status.is_success() {
            return Ok(());
        }
        // The service's own explanation helps the operator; it carries no
        // secret of ours.
        let body = r.text().await.unwrap_or_default();
        let body: String = body.chars().take(300).collect();
        Err(SendError::Provider(format!("{status}: {body}")))
    }
}

/// One request to sign with AWS Signature Version 4.
pub struct Sigv4<'a> {
    pub method: &'a str,
    pub path: &'a str,
    /// Lower-case names, sorted, each signed; `host` and `x-amz-date` among them.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
    pub region: &'a str,
    pub service: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    // HMAC accepts keys of any length.
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}

/// The `Authorization` header of an AWS Signature Version 4 request
/// (no query string).
pub fn sigv4(r: &Sigv4<'_>) -> String {
    let amz_date = r.headers.iter().find(|(k, _)| *k == "x-amz-date").map(|(_, v)| *v).unwrap_or_default();
    let date = amz_date.get(..8).unwrap_or_default();
    let canonical_headers: String = r.headers.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
    let signed = r.headers.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    let canonical = format!("{}\n{}\n\n{canonical_headers}\n{signed}\n{}", r.method, r.path, hex(&Sha256::digest(r.body)));
    let scope = format!("{date}/{}/{}/aws4_request", r.region, r.service);
    let to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex(&Sha256::digest(canonical.as_bytes())));
    let mut key = hmac(format!("AWS4{}", r.secret_access_key).as_bytes(), date);
    for part in [r.region, r.service, "aws4_request"] {
        key = hmac(&key, part);
    }
    let signature = hex(&hmac(&key, &to_sign));
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}", r.access_key_id)
}

#[cfg(test)]
mod tests {
    use super::super::EmailProvider;
    use super::*;
    use axum::{Router, http::HeaderMap, http::StatusCode, routing::post};
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;

    /// Records every request; `/fail…` paths answer 400 with an explanation.
    async fn mock() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s = seen.clone();
        let app = Router::new().fallback(post(move |uri: axum::http::Uri, h: HeaderMap, body: String| {
            let s = s.clone();
            async move {
                let fail = uri.path().starts_with("/fail");
                s.lock().unwrap().push((uri.path().to_owned(), h, body));
                if fail { (StatusCode::BAD_REQUEST, "sender not verified") } else { (StatusCode::OK, "{}") }
            }
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

    fn provider(v: Value) -> EmailProvider {
        serde_json::from_value(v).unwrap()
    }

    fn msg(html: Option<&str>) -> EmailMessage {
        EmailMessage { to: "Ann <ann@example.com>".into(), subject: "Your code".into(), text: "123456".into(), html: html.map(Into::into) }
    }

    /// The `get-vanilla` case of AWS's Signature Version 4 test suite.
    #[test]
    fn sigv4_matches_the_aws_test_suite() {
        let auth = sigv4(&Sigv4 {
            method: "GET",
            path: "/",
            headers: &[("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")],
            body: b"",
            region: "us-east-1",
            service: "service",
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        });
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn services_have_their_own_endpoints() {
        let url = |v: Value| if let EmailProvider::Api(a) = provider(v) { a.url().ok() } else { None };
        let from = "no-reply@example.com";
        let cases = [
            (json!({"provider": "sendgrid", "api_key": "k", "from": from}), "https://api.sendgrid.com/v3/mail/send"),
            (json!({"provider": "mailgun", "api_key": "k", "domain": "mg.example.com", "from": from}), "https://api.mailgun.net/v3/mg.example.com/messages"),
            (
                json!({"provider": "mailgun", "api_key": "k", "domain": "mg.example.com", "from": from, "region": "eu"}),
                "https://api.eu.mailgun.net/v3/mg.example.com/messages",
            ),
            (json!({"provider": "postmark", "server_token": "k", "from": from}), "https://api.postmarkapp.com/email"),
            (
                json!({"provider": "ses", "region": "eu-west-1", "access_key_id": "a", "secret_access_key": "s", "from": from}),
                "https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails",
            ),
            (json!({"provider": "resend", "api_key": "k", "from": from}), "https://api.resend.com/emails"),
            (json!({"provider": "brevo", "api_key": "k", "from": from}), "https://api.brevo.com/v3/smtp/email"),
            (json!({"provider": "sendinblue", "api_key": "k", "from": from}), "https://api.brevo.com/v3/smtp/email"),
            (json!({"provider": "sparkpost", "api_key": "k", "from": from}), "https://api.sparkpost.com/api/v1/transmissions"),
            (json!({"provider": "sparkpost", "api_key": "k", "from": from, "region": "eu"}), "https://api.eu.sparkpost.com/api/v1/transmissions"),
            (json!({"provider": "mailjet", "api_key": "k", "secret_key": "s", "from": from}), "https://api.mailjet.com/v3.1/send"),
            (json!({"provider": "mandrill", "api_key": "k", "from": from}), "https://mandrillapp.com/api/1.0/messages/send"),
            (json!({"provider": "mailchimp", "api_key": "k", "from": from}), "https://mandrillapp.com/api/1.0/messages/send"),
            (json!({"provider": "resend", "api_key": "k", "from": from, "api_base": "https://mail.example.com/"}), "https://mail.example.com/emails"),
        ];
        for (v, want) in cases {
            assert_eq!(url(v).as_deref(), Some(want));
        }
        // Configurations round-trip, and the built-in providers keep their tags.
        let ses = json!({"provider": "ses", "region": "us-east-1", "access_key_id": "a", "secret_access_key": "s", "from": from, "configuration_set": null, "api_base": null});
        assert_eq!(serde_json::to_value(provider(ses.clone())).unwrap(), ses);
        assert!(matches!(provider(json!({"provider": "log"})), EmailProvider::Log));
        let err = |v: Value| serde_json::from_value::<EmailProvider>(v).unwrap_err().to_string();
        assert!(err(json!({"provider": "sendgrid", "from": from})).contains("missing field `api_key`"));
        assert!(err(json!({"provider": "smtp", "host": "h"})).contains("missing field `port`"));
        assert!(err(json!({"provider": "carrier-pigeon"})).contains("unknown variant"));
        assert_eq!(serde_json::to_value(EmailProvider::Log).unwrap(), json!({"provider": "log"}));
        let smtp = json!({"provider": "smtp", "host": "h", "port": 465, "security": "tls", "username": "u", "password": "p", "from": from});
        let http = json!({"provider": "http", "endpoint": "https://hook.example/mail", "signing_key": "k"});
        for v in [smtp, http] {
            assert_eq!(serde_json::to_value(provider(v.clone())).unwrap(), v);
        }
    }

    #[tokio::test]
    async fn messages_go_out_in_each_services_format() {
        let (base, seen) = mock().await;
        let http = reqwest::Client::new();
        let from = "Example <no-reply@example.com>";
        let providers = [
            json!({"provider": "sendgrid", "api_key": "sg-key", "from": from}),
            json!({"provider": "mailgun", "api_key": "mg-key", "domain": "mg.example.com", "from": from}),
            json!({"provider": "postmark", "server_token": "pm-token", "from": from, "message_stream": "codes"}),
            json!({"provider": "ses", "region": "eu-west-1", "access_key_id": "AKID", "secret_access_key": "secret", "from": from, "configuration_set": "otp"}),
            json!({"provider": "resend", "api_key": "re-key", "from": from}),
            json!({"provider": "brevo", "api_key": "br-key", "from": from}),
            json!({"provider": "sparkpost", "api_key": "sp-key", "from": from}),
            json!({"provider": "mailjet", "api_key": "mj-key", "secret_key": "mj-secret", "from": from}),
            json!({"provider": "mandrill", "api_key": "md-key", "from": from}),
        ];
        for mut p in providers.clone() {
            p["api_base"] = json!(base);
            let p = provider(p);
            p.send(&http, &super::super::SmtpTls::default(), &msg(Some("<b>123456</b>"))).await.unwrap();
            p.send(&http, &super::super::SmtpTls::default(), &msg(None)).await.unwrap();
        }
        {
            let seen = seen.lock().unwrap();
            let req = |i: usize| {
                let (path, h, body) = &seen[i * 2];
                let json: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                (path.clone(), h.clone(), body.clone(), json)
            };
            let header = |h: &HeaderMap, k: &str| h.get(k).unwrap().to_str().unwrap().to_owned();

            let (path, h, _, b) = req(0);
            assert_eq!(path, "/v3/mail/send");
            assert_eq!(header(&h, "authorization"), "Bearer sg-key");
            assert_eq!(b["personalizations"][0]["to"][0], json!({"email": "ann@example.com", "name": "Ann"}));
            assert_eq!(b["from"], json!({"email": "no-reply@example.com", "name": "Example"}));
            assert_eq!(b["content"][1], json!({"type": "text/html", "value": "<b>123456</b>"}));

            let (path, h, body, _) = req(1);
            assert_eq!(path, "/v3/mg.example.com/messages");
            assert_eq!(header(&h, "authorization"), format!("Basic {}", data_encoding::BASE64.encode(b"api:mg-key")));
            assert!(body.contains("subject=Your+code") && body.contains("html=%3Cb%3E123456"), "{body}");

            let (path, h, _, b) = req(2);
            assert_eq!(path, "/email");
            assert_eq!(header(&h, "x-postmark-server-token"), "pm-token");
            assert_eq!((b["To"].as_str(), b["MessageStream"].as_str()), (Some("Ann <ann@example.com>"), Some("codes")));

            let (path, h, _, b) = req(3);
            assert_eq!(path, "/v2/email/outbound-emails");
            let auth = header(&h, "authorization");
            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKID/") && auth.contains("/eu-west-1/ses/aws4_request"), "{auth}");
            assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date"), "{auth}");
            assert_eq!(header(&h, "x-amz-date").len(), 16);
            assert_eq!(b["Content"]["Simple"]["Body"]["Html"]["Data"], "<b>123456</b>");
            assert_eq!(b["ConfigurationSetName"], "otp");

            let (path, h, _, b) = req(4);
            assert_eq!((path.as_str(), header(&h, "authorization").as_str()), ("/emails", "Bearer re-key"));
            assert_eq!(b["to"], json!(["Ann <ann@example.com>"]));

            let (path, h, _, b) = req(5);
            assert_eq!((path.as_str(), header(&h, "api-key").as_str()), ("/v3/smtp/email", "br-key"));
            assert_eq!(b["sender"]["name"], "Example");

            let (path, h, _, b) = req(6);
            assert_eq!((path.as_str(), header(&h, "authorization").as_str()), ("/api/v1/transmissions", "sp-key"));
            assert_eq!(b["recipients"][0]["address"]["email"], "ann@example.com");

            let (path, h, _, b) = req(7);
            assert_eq!(path, "/v3.1/send");
            assert_eq!(header(&h, "authorization"), format!("Basic {}", data_encoding::BASE64.encode(b"mj-key:mj-secret")));
            assert_eq!(b["Messages"][0]["To"][0], json!({"Email": "ann@example.com", "Name": "Ann"}));

            let (path, _, _, b) = req(8);
            assert_eq!(path, "/api/1.0/messages/send");
            assert_eq!((b["key"].as_str(), b["message"]["from_name"].as_str()), (Some("md-key"), Some("Example")));

            // Without HTML only the text part goes out.
            let (_, _, body, b) = (&seen[1].0, &seen[1].1, &seen[1].2, serde_json::from_str::<Value>(&seen[1].2).unwrap());
            assert_eq!(b["content"].as_array().unwrap().len(), 1, "{body}");
            let ses: Value = serde_json::from_str(&seen[7].2).unwrap();
            assert!(ses["Content"]["Simple"]["Body"].get("Html").is_none());
            // A sender without a display name sends the bare address.
        }
        let (base, seen) = mock().await;
        let bare = provider(json!({"provider": "mandrill", "api_key": "k", "from": "no-reply@example.com", "api_base": base}));
        bare.send(&http, &super::super::SmtpTls::default(), &msg(None)).await.unwrap();
        let b: Value = serde_json::from_str(&seen.lock().unwrap()[0].2).unwrap();
        assert!(b["message"].get("from_name").is_none());
    }

    #[tokio::test]
    async fn bad_configuration_and_service_errors_are_reported() {
        let (base, _) = mock().await;
        let http = reqwest::Client::new();
        let tls = super::super::SmtpTls::default();
        let send = |v: Value| async { provider(v).send(&http, &tls, &msg(None)).await };
        let invalid = |r: Result<(), SendError>, want: &str| assert!(matches!(&r, Err(SendError::Invalid(e)) if e.contains(want)), "{r:?}");

        invalid(send(json!({"provider": "resend", "api_key": "k", "from": "not an address", "api_base": base})).await, "from");
        let ok = provider(json!({"provider": "resend", "api_key": "k", "from": "a@example.com", "api_base": base}));
        let r = ok.send(&http, &tls, &EmailMessage { to: "nobody".into(), ..msg(None) }).await;
        invalid(r, "to");
        invalid(
            send(json!({"provider": "ses", "region": "eu-west-1/x", "access_key_id": "a", "secret_access_key": "s", "from": "a@example.com"})).await,
            "region",
        );
        invalid(send(json!({"provider": "mailgun", "api_key": "k", "domain": "", "from": "a@example.com"})).await, "domain");
        invalid(
            send(json!({"provider": "ses", "region": "eu-west-1", "access_key_id": "a", "secret_access_key": "s", "from": "a@example.com", "api_base": "not a url"}))
                .await,
            "api_base",
        );

        // The service refuses: its explanation is passed on.
        let r = send(json!({"provider": "sendgrid", "api_key": "k", "from": "a@example.com", "api_base": format!("{base}/fail")})).await;
        assert!(matches!(&r, Err(SendError::Provider(e)) if e.contains("400") && e.contains("sender not verified")), "{r:?}");
        // Nothing listens there.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let r = send(json!({"provider": "postmark", "server_token": "k", "from": "a@example.com", "api_base": format!("http://{closed}")})).await;
        assert!(matches!(r, Err(SendError::Provider(_))), "{r:?}");
        // On a default port (no port in the Host header), an unreachable host.
        let r = send(json!({"provider": "ses", "region": "eu-west-1", "access_key_id": "a", "secret_access_key": "s", "from": "a@example.com", "api_base": "http://ses.invalid"})).await;
        assert!(matches!(r, Err(SendError::Provider(_))), "{r:?}");
    }
}
