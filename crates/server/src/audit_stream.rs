//! Streams audit events to external log endpoints as JSON Lines.
//!
//! Besides being stored with the change that caused them, committed audit
//! events are queued in Postgres for every configured sink (in the same
//! transaction, by a trigger), and workers ship them in batches: one JSON
//! object per line. An event leaves a sink's queue only once the sink took
//! it, so delivery is at least once and survives restarts and outages; the
//! event `id` is unique for de-duplication.
//!
//! Sinks come from `OAUTHZ_AUDIT_SINKS` (a JSON array, or `_FILE`):
//!
//! ```json
//! [{"name": "siem", "type": "http", "url": "https://siem.example.com/ingest",
//!   "headers": {"Authorization": "Bearer …"}, "gzip": true},
//!  {"name": "vector", "type": "tcp", "address": "vector.logging:9000", "tls": true,
//!   "event_types": ["session.*", "user.*"], "omit_fields": ["ip", "user_agent"]},
//!  {"name": "disk", "type": "file", "path": "/var/log/oauthz/audit.jsonl"},
//!  {"name": "stdout", "type": "stdout"}]
//! ```

use crate::client_tls::ClientTls;
use oauthz_tls::{rustls, tokio_rustls};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::Value;

use crate::state::AppState;

/// Every streamed line carries this, to tell audit events from other logs.
pub const KIND: &str = "oauthz.audit";
/// Sinks no instance has refreshed for this long are dropped with their backlog.
pub const SINK_EXPIRY_DAYS: i32 = 7;

/// One configured sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sink {
    /// Unique name (`[a-z0-9_-]`, at most 64): its queue in the database.
    pub name: String,
    pub target: Target,
    /// Only these event types (`session.login_failed`, a group `session.*`,
    /// or `*`). Empty: all.
    pub event_types: Vec<String>,
    /// Never these event types (same patterns).
    pub exclude_event_types: Vec<String>,
    /// Only events of these tenants (ids). Empty: all.
    pub tenants: Vec<String>,
    /// Top-level fields left out of every line (e.g. `ip`, `user_agent`).
    pub omit_fields: Vec<String>,
    /// Events per batch (1–5000, default 500).
    pub batch_size: u32,
    /// How long an idle worker waits before looking again (default 1000 ms).
    pub poll_interval_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// POST of a batch as `application/x-ndjson`; any 2xx accepts it.
    Http { url: url::Url, headers: Vec<(String, String)>, gzip: bool, timeout_secs: u64, ca_file: Option<PathBuf> },
    /// Lines written to a TCP connection (Vector, Fluent Bit, Logstash, …).
    Tcp { address: String, tls: bool, server_name: Option<String>, ca_file: Option<PathBuf> },
    /// Lines appended to a file (and synced) for a log shipper to pick up.
    File { path: PathBuf },
    /// Lines on standard output.
    Stdout,
}

impl Target {
    fn kind(&self) -> &'static str {
        match self {
            Target::Http { .. } => "http",
            Target::Tcp { .. } => "tcp",
            Target::File { .. } => "file",
            Target::Stdout => "stdout",
        }
    }
}

/// Parses `OAUTHZ_AUDIT_SINKS`.
pub fn parse(json: &str) -> anyhow::Result<Vec<Sink>> {
    let v: Value = serde_json::from_str(json).context("OAUTHZ_AUDIT_SINKS must be a JSON array of sinks")?;
    let Value::Array(items) = v else { bail!("OAUTHZ_AUDIT_SINKS must be a JSON array of sinks") };
    let mut out: Vec<Sink> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let sink = parse_one(item).with_context(|| format!("OAUTHZ_AUDIT_SINKS[{i}]"))?;
        if out.iter().any(|s| s.name == sink.name) {
            bail!("OAUTHZ_AUDIT_SINKS: duplicate sink name {:?}", sink.name);
        }
        out.push(sink);
    }
    Ok(out)
}

fn parse_one(v: &Value) -> anyhow::Result<Sink> {
    let Value::Object(o) = v else { bail!("a sink is a JSON object") };
    let str_of = |k: &str| -> anyhow::Result<Option<String>> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => bail!("{k} must be a string"),
        }
    };
    let list_of = |k: &str| -> anyhow::Result<Vec<String>> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_owned).with_context(|| format!("{k} must be a list of strings"))).collect(),
            Some(_) => bail!("{k} must be a list of strings"),
        }
    };
    let bool_of = |k: &str| -> anyhow::Result<bool> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => bail!("{k} must be true or false"),
        }
    };
    let num_of = |k: &str, default: u64, min: u64, max: u64| -> anyhow::Result<u64> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(default),
            Some(n) => match n.as_u64() {
                Some(n) if (min..=max).contains(&n) => Ok(n),
                _ => bail!("{k} must be a whole number from {min} to {max}"),
            },
        }
    };

    let name = str_of("name")?.context("name is required")?;
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        bail!("name {name:?} must be 1-64 of a-z, 0-9, - and _");
    }
    let kind = str_of("type")?.context("type is required (http, tcp, file or stdout)")?;
    let common = ["name", "type", "event_types", "exclude_event_types", "tenants", "omit_fields", "batch_size", "poll_interval_ms"];
    let (target, own): (Target, &[&str]) = match kind.as_str() {
        "http" => {
            let url: url::Url = str_of("url")?.context("url is required")?.parse().context("url")?;
            if !matches!(url.scheme(), "http" | "https") {
                bail!("url must be http(s)");
            }
            let headers = match o.get("headers") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Object(h)) => h
                    .iter()
                    .map(|(k, v)| {
                        let v = v.as_str().with_context(|| format!("header {k} must be a string"))?;
                        reqwest::header::HeaderName::from_bytes(k.as_bytes()).with_context(|| format!("header name {k:?}"))?;
                        reqwest::header::HeaderValue::from_str(v).with_context(|| format!("header {k} value"))?;
                        Ok((k.clone(), v.to_owned()))
                    })
                    .collect::<anyhow::Result<_>>()?,
                Some(_) => bail!("headers must be an object of strings"),
            };
            let target = Target::Http {
                url,
                headers,
                gzip: bool_of("gzip")?,
                timeout_secs: num_of("timeout_secs", 10, 1, 300)?,
                ca_file: str_of("ca_file")?.map(Into::into),
            };
            (target, &["url", "headers", "gzip", "timeout_secs", "ca_file"])
        }
        "tcp" => {
            let address = str_of("address")?.context("address (host:port) is required")?;
            let (host, port) = address.rsplit_once(':').context("address must be host:port")?;
            if host.is_empty() || port.parse::<u16>().is_err() {
                bail!("address must be host:port");
            }
            let target = Target::Tcp { address, tls: bool_of("tls")?, server_name: str_of("server_name")?, ca_file: str_of("ca_file")?.map(Into::into) };
            (target, &["address", "tls", "server_name", "ca_file"])
        }
        "file" => (Target::File { path: str_of("path")?.context("path is required")?.into() }, &["path"]),
        "stdout" => (Target::Stdout, &[]),
        other => bail!("unknown sink type {other:?} (http, tcp, file or stdout)"),
    };
    for k in o.keys() {
        if !common.contains(&k.as_str()) && !own.contains(&k.as_str()) {
            bail!("unknown field {k:?} for a {kind} sink");
        }
    }
    let event_types = list_of("event_types")?;
    let exclude_event_types = list_of("exclude_event_types")?;
    for p in event_types.iter().chain(&exclude_event_types) {
        let ok = p == "*"
            || p.strip_suffix(".*")
                .map_or_else(|| oauthz_store::EventType::parse(p).is_some(), |g| oauthz_store::EventType::ALL.iter().any(|t| t.group() == g));
        if !ok {
            bail!("event type pattern {p:?} matches no event type (use a type like session.login_failed, a group like session.*, or *)");
        }
    }
    Ok(Sink {
        name,
        target,
        event_types,
        exclude_event_types,
        tenants: list_of("tenants")?,
        omit_fields: list_of("omit_fields")?,
        batch_size: num_of("batch_size", 500, 1, 5000)? as u32,
        poll_interval_ms: num_of("poll_interval_ms", 1000, 50, 60_000)?,
    })
}

fn matches(pattern: &str, event_type: &str) -> bool {
    pattern == "*" || pattern == event_type || pattern.strip_suffix(".*").is_some_and(|g| event_type.split('.').next() == Some(g))
}

impl Sink {
    /// Whether the sink wants this event.
    pub fn wants(&self, event: &Value) -> bool {
        let t = event.get("event_type").and_then(Value::as_str).unwrap_or_default();
        let tenant = event.get("tenant_id").and_then(Value::as_str).unwrap_or_default();
        (self.event_types.is_empty() || self.event_types.iter().any(|p| matches(p, t)))
            && !self.exclude_event_types.iter().any(|p| matches(p, t))
            && (self.tenants.is_empty() || self.tenants.iter().any(|x| x == tenant))
    }

    /// The JSON line for an event (without the newline).
    pub fn line(&self, mut event: Value) -> String {
        if let Value::Object(o) = &mut event {
            for f in &self.omit_fields {
                o.remove(f);
            }
            o.insert("kind".into(), Value::String(KIND.into()));
        }
        event.to_string()
    }
}

// ---------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------

trait Stream: tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

enum Transport {
    Http { client: reqwest::Client, url: url::Url, headers: reqwest::header::HeaderMap, gzip: bool },
    Tcp { address: String, tls: Option<(tokio_rustls::TlsConnector, rustls::pki_types::ServerName<'static>)>, conn: Option<Box<dyn Stream>> },
    File { path: PathBuf },
    Stdout,
}

impl Transport {
    fn new(t: &Target, client_tls: &ClientTls) -> anyhow::Result<Self> {
        Ok(match t {
            Target::Http { url, headers, gzip, timeout_secs, ca_file } => {
                // Operator-configured endpoints may be internal: no SSRF guard.
                // The sink's own `ca_file` adds to OAUTHZ_CLIENT_TLS_*.
                let b = reqwest::Client::builder()
                    .use_preconfigured_tls(client_tls.config(ca_file.as_deref())?)
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(concat!("oauthz/", env!("CARGO_PKG_VERSION")))
                    .connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(*timeout_secs));
                let mut h = reqwest::header::HeaderMap::new();
                for (k, v) in headers {
                    h.insert(reqwest::header::HeaderName::from_bytes(k.as_bytes())?, reqwest::header::HeaderValue::from_str(v)?);
                }
                Transport::Http { client: b.build()?, url: url.clone(), headers: h, gzip: *gzip }
            }
            Target::Tcp { address, tls, server_name, ca_file } => {
                let tls = if *tls {
                    let config = client_tls.config(ca_file.as_deref())?;
                    let host =
                        server_name.clone().unwrap_or_else(|| address.rsplit_once(':').map_or(address.clone(), |(h, _)| h.trim_matches(['[', ']']).to_owned()));
                    let name = rustls::pki_types::ServerName::try_from(host).context("tls server name")?;
                    Some((tokio_rustls::TlsConnector::from(Arc::new(config)), name))
                } else {
                    None
                };
                Transport::Tcp { address: address.clone(), tls, conn: None }
            }
            Target::File { path } => Transport::File { path: path.clone() },
            Target::Stdout => Transport::Stdout,
        })
    }

    /// Delivers a batch of JSON Lines (each ending in a newline).
    async fn send(&mut self, body: Vec<u8>) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;
        match self {
            Transport::Http { client, url, headers, gzip } => {
                let mut req = client.post(url.clone()).headers(headers.clone()).header(reqwest::header::CONTENT_TYPE, "application/x-ndjson");
                let body = if *gzip {
                    use std::io::Write;
                    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    enc.write_all(&body)?;
                    req = req.header(reqwest::header::CONTENT_ENCODING, "gzip");
                    enc.finish()?
                } else {
                    body
                };
                let res = req.body(body).send().await.context("request failed")?;
                if !res.status().is_success() {
                    bail!("endpoint answered {}", res.status());
                }
                Ok(())
            }
            Transport::Tcp { address, tls, conn } => {
                if conn.is_none() {
                    let tcp =
                        tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(address.as_str())).await.context("connect timed out")??;
                    tcp.set_nodelay(true)?;
                    *conn = Some(match tls {
                        Some((connector, name)) => Box::new(connector.connect(name.clone(), tcp).await.context("TLS handshake")?),
                        None => Box::new(tcp),
                    });
                }
                let c = conn.as_mut().expect("connected");
                let wrote = tokio::time::timeout(Duration::from_secs(30), async {
                    c.write_all(&body).await?;
                    c.flush().await
                })
                .await
                .unwrap_or_else(write_timed_out);
                // A broken or stalled connection is dropped; the next batch reconnects.
                if wrote.is_err() {
                    *conn = None;
                }
                Ok(wrote?)
            }
            Transport::File { path } => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                    use std::io::Write;
                    let mut o = std::fs::OpenOptions::new();
                    o.create(true).append(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                    let mut f = o.open(&path).with_context(|| format!("open {}", path.display()))?;
                    f.write_all(&body)?;
                    f.sync_data()?;
                    Ok(())
                })
                .await?
            }
            Transport::Stdout => {
                // Holding the lock keeps log lines from interleaving.
                tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                    use std::io::Write;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&body)?;
                    out.flush()?;
                    Ok(())
                })
                .await?
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

/// Delivery counters per sink, for `/metrics`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SinkStats {
    pub delivered: u64,
    pub filtered: u64,
    pub failures: u64,
    pub backlog: i64,
}

/// A sink with its connection.
pub struct Deliverer {
    pub sink: Sink,
    transport: Transport,
}

impl Deliverer {
    pub fn new(sink: Sink, client_tls: &ClientTls) -> anyhow::Result<Self> {
        let transport = Transport::new(&sink.target, client_tls).with_context(|| format!("audit sink {}", sink.name))?;
        Ok(Self { sink, transport })
    }

    /// Ships one batch of the sink's queue. Returns how many events left
    /// the queue (delivered or filtered out); on error nothing does.
    pub async fn deliver_once(&mut self, s: &AppState) -> anyhow::Result<usize> {
        let mut tx = s.db.begin().await?;
        let batch = oauthz_store::audit::stream::claim(&mut tx, &self.sink.name, i64::from(self.sink.batch_size)).await?;
        if batch.is_empty() {
            tx.commit().await?;
            return Ok(0);
        }
        let seqs: Vec<i64> = batch.iter().map(|(seq, _)| *seq).collect();
        let mut body = Vec::new();
        let mut sent = 0u64;
        for (_, event) in batch {
            if self.sink.wants(&event) {
                body.extend_from_slice(self.sink.line(event).as_bytes());
                body.push(b'\n');
                sent += 1;
            }
        }
        let filtered = seqs.len() as u64 - sent;
        if !body.is_empty() {
            // The rows stay locked (and queued) until the sink took them.
            if let Err(e) = self.transport.send(body).await {
                s.metrics.audit_sink(&self.sink.name, |st| st.failures += 1);
                return Err(e);
            }
        }
        oauthz_store::audit::stream::ack(&mut tx, &self.sink.name, &seqs).await?;
        tx.commit().await?;
        s.metrics.audit_sink(&self.sink.name, |st| {
            st.delivered += sent;
            st.filtered += filtered;
        });
        Ok(seqs.len())
    }

    /// Ships everything queued (tests and graceful drains).
    pub async fn drain(&mut self, s: &AppState) -> anyhow::Result<usize> {
        let mut total = 0;
        loop {
            let n = self.deliver_once(s).await?;
            if n == 0 {
                return Ok(total);
            }
            total += n;
        }
    }
}

/// Registers the configured sinks so events are queued for them.
pub async fn register(s: &AppState) -> anyhow::Result<()> {
    let names: Vec<String> = s.config.audit_sinks.iter().map(|k| k.name.clone()).collect();
    oauthz_store::audit::stream::register(&s.db, &names).await?;
    Ok(())
}

/// One worker per sink, until `shutdown`. On shutdown each finishes its
/// current batch; what is still queued is shipped after the next start.
pub fn spawn_workers(s: AppState, shutdown: tokio::sync::watch::Receiver<bool>) -> Vec<tokio::task::JoinHandle<()>> {
    s.config.audit_sinks.clone().into_iter().map(|sink| tokio::spawn(run(s.clone(), sink, shutdown.clone()))).collect()
}

async fn run(s: AppState, sink: Sink, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut d = match Deliverer::new(sink, &s.client_tls) {
        Ok(d) => d,
        Err(e) => return tracing::error!(error = %format!("{e:#}"), "audit sink disabled"),
    };
    tracing::info!(sink = %d.sink.name, kind = d.sink.target.kind(), "streaming audit events");
    let idle = Duration::from_millis(d.sink.poll_interval_ms);
    let mut backoff = Duration::from_secs(1);
    let mut last_backlog = std::time::Instant::now() - Duration::from_secs(60);
    loop {
        if *shutdown.borrow() {
            break;
        }
        let wait = match d.deliver_once(&s).await {
            Ok(0) => {
                backoff = Duration::from_secs(1);
                idle
            }
            Ok(_) => {
                backoff = Duration::from_secs(1);
                Duration::ZERO
            }
            Err(e) => {
                tracing::warn!(sink = %d.sink.name, error = %format!("{e:#}"), retry_in_secs = backoff.as_secs(), "audit sink delivery failed");
                let w = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(60));
                w
            }
        };
        if last_backlog.elapsed() >= Duration::from_secs(15) {
            last_backlog = std::time::Instant::now();
            if let Ok(n) = oauthz_store::audit::stream::backlog(&s.db, &d.sink.name).await {
                s.metrics.audit_sink(&d.sink.name, |st| st.backlog = n);
            }
        }
        if !wait.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => {}
            }
        }
    }
}

/// For `/metrics`: a snapshot of the per-sink counters.
pub type StatsMap = BTreeMap<String, SinkStats>;

/// A stalled sink: the write did not finish in time.
fn write_timed_out(_: tokio::time::error::Elapsed) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn a_stalled_write_times_out() {
        let elapsed = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>()).await.unwrap_err();
        assert_eq!(write_timed_out(elapsed).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn parses_sinks_and_refuses_mistakes() {
        let sinks = parse(
            r#"[{"name":"siem","type":"http","url":"https://siem.example.com/x","headers":{"Authorization":"Bearer t"},"gzip":true,
                 "event_types":["session.*"],"exclude_event_types":["session.login_failed"],"omit_fields":["ip"]},
                {"name":"vec","type":"tcp","address":"vector:9000","tls":true},
                {"name":"disk","type":"file","path":"/tmp/a.jsonl","batch_size":10},
                {"name":"out","type":"stdout"}]"#,
        )
        .unwrap();
        assert_eq!(sinks.len(), 4);
        assert_eq!(sinks[2].batch_size, 10);
        assert_eq!(sinks[0].batch_size, 500);
        for bad in [
            r#"{}"#,
            r#"[{"type":"stdout"}]"#,
            r#"[{"name":"A","type":"stdout"}]"#,
            r#"[{"name":"a","type":"stdout"},{"name":"a","type":"stdout"}]"#,
            r#"[{"name":"a","type":"smtp"}]"#,
            r#"[{"name":"a","type":"http","url":"ftp://x"}]"#,
            r#"[{"name":"a","type":"tcp","address":"nohost"}]"#,
            r#"[{"name":"a","type":"stdout","path":"/x"}]"#,
            r#"[{"name":"a","type":"stdout","event_types":["nope.*"]}]"#,
            r#"[{"name":"a","type":"stdout","batch_size":0}]"#,
            r#"[{"name":"a","type":"http","url":"https://x","headers":{"bad name":"v"}}]"#,
            r#"[{"name":"a","type":"http","url":"https://x","headers":["x"]}]"#,
            r#"[{"name":7,"type":"stdout"}]"#,
            r#"[{"name":"a","type":"stdout","tenants":"t1"}]"#,
            r#"[{"name":"a","type":"tcp","address":"vector:9000","tls":"yes"}]"#,
            r#"[{"name":"a","type":"tcp","address":":9000"}]"#,
            r#"[{"name":"a","type":"tcp","address":"vector:http"}]"#,
            r#"[{"name":"a","type":"stdout","event_types":[7]}]"#,
            r#"[{"name":"a","type":"http","url":"https://x","headers":{"X-Token":7}}]"#,
            r#"[{"name":"a","type":"http","url":"https://x","headers":{"X-Token":"a\nb"}}]"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        // Headers and flags are optional.
        let plain = parse(r#"[{"name":"plain","type":"http","url":"https://siem.example.com"}]"#).unwrap();
        assert_eq!(plain[0].target.kind(), "http");
        let kinds: Vec<&str> = sinks.iter().map(|s| s.target.kind()).collect();
        assert_eq!(kinds, ["http", "tcp", "file", "stdout"]);
    }

    #[test]
    fn filters_and_shapes_lines() {
        let s = &parse(r#"[{"name":"a","type":"stdout","event_types":["session.*","org.created"],"exclude_event_types":["session.login_failed"],"tenants":["t1"],"omit_fields":["ip"]}]"#).unwrap()[0];
        let ev = |t: &str, tenant: &str| json!({"event_type": t, "tenant_id": tenant, "ip": "1.2.3.4", "id": "e"});
        assert!(s.wants(&ev("session.login_succeeded", "t1")));
        assert!(s.wants(&ev("org.created", "t1")));
        assert!(!s.wants(&ev("session.login_failed", "t1")));
        assert!(!s.wants(&ev("org.updated", "t1")));
        assert!(!s.wants(&ev("org.created", "t2")));
        let line: Value = serde_json::from_str(&s.line(ev("org.created", "t1"))).unwrap();
        assert_eq!(line["kind"], KIND);
        assert!(line.get("ip").is_none());
        assert_eq!(line["id"], "e");
        assert_eq!(s.line(json!("not an object")), "\"not an object\"", "only objects are shaped");
    }
}
