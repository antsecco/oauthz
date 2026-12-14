//! `oauthz <group> <command>`: the management API from the command line.
//!
//! The commands come from the `openapi.json` compiled into the binary, so
//! they match the server they ship with: path parameters are positional
//! arguments, query parameters and request body fields are `--name value`
//! options, and the summary of each operation is its help. [`COMMANDS`]
//! names every operation; a test fails when a route has no command.
//!
//! The tenant and the credentials come from the environment: `OAUTHZ_URL`
//! (the tenant's host) and `OAUTHZ_TOKEN` or `OAUTHZ_TOKEN_FILE` (a personal
//! or service-account token). The token is never taken as an argument, where
//! other users of the machine could read it in the process list.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;

use serde_json::{Map, Value};

/// Where the CLI reads its settings (the process environment in production).
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `(group, command, operationId)`, in the order the help lists them.
pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("actions", "events", "actions_catalog"),
    ("actions", "list-targets", "actions_list_targets"),
    ("actions", "create-target", "actions_create_target"),
    ("actions", "get-target", "actions_get_target"),
    ("actions", "delete-target", "actions_delete_target"),
    ("actions", "deliveries", "actions_deliveries"),
    ("actions", "list-executions", "actions_list_executions"),
    ("actions", "set-execution", "actions_set_execution"),
    ("analytics", "sign-ins", "analytics_sign_ins"),
    ("apps", "list", "projects_list_all_apps"),
    ("apps", "create", "projects_create_tenant_app"),
    ("apps", "get", "projects_get_app"),
    ("apps", "update", "projects_update_app"),
    ("apps", "delete", "projects_delete_app"),
    ("apps", "rotate-secret", "projects_rotate_secret"),
    ("audit", "list", "audit_list"),
    ("audit", "export", "audit_export"),
    ("audit", "verify", "audit_verify"),
    ("authz", "check", "authz_check"),
    ("authz", "write", "authz_write"),
    ("discovery", "context", "context"),
    ("discovery", "branding", "branding"),
    ("discovery", "openapi", "openapi"),
    ("domains", "list", "domains_list"),
    ("domains", "create", "domains_create"),
    ("domains", "get", "domains_get_one"),
    ("domains", "delete", "domains_delete"),
    ("domains", "verify", "domains_verify"),
    ("idps", "list", "idps_list"),
    ("idps", "create", "idps_create"),
    ("idps", "get", "idps_get_one"),
    ("idps", "update", "idps_update"),
    ("idps", "delete", "idps_remove"),
    ("impersonations", "list", "impersonation_list"),
    ("impersonations", "revoke", "impersonation_revoke"),
    ("impersonations", "start", "impersonation_start"),
    ("impersonations", "check", "impersonation_check"),
    ("impersonations", "current", "impersonation_current"),
    ("impersonations", "stop", "impersonation_stop"),
    ("keys", "list", "keys_list"),
    ("keys", "rotate", "keys_rotate"),
    ("me", "get", "me_me"),
    ("me", "update", "me_update"),
    ("me", "workspace", "me_set_workspace"),
    ("me", "audit", "me_my_audit"),
    ("me", "consents", "me_consents"),
    ("me", "revoke-consent", "me_revoke_consent"),
    ("me", "credentials", "me_list_credentials"),
    ("me", "remove-credential", "me_remove_credential"),
    ("me", "devices", "me_devices"),
    ("me", "remove-device", "me_remove_device"),
    ("me", "identities", "me_identities"),
    ("me", "unlink-identity", "me_unlink_identity"),
    ("me", "start-passkey", "me_passkey_start"),
    ("me", "finish-passkey", "me_passkey_finish"),
    ("me", "change-password", "me_change_password"),
    ("me", "regenerate-recovery-codes", "me_regenerate_recovery"),
    ("me", "sessions", "me_sessions"),
    ("me", "end-session", "me_end_session"),
    ("me", "end-other-sessions", "me_end_other_sessions"),
    ("me", "tokens", "principals_my_tokens"),
    ("me", "create-token", "principals_create_my_token"),
    ("me", "revoke-token", "principals_revoke_my_token"),
    ("me", "start-totp", "me_totp_start"),
    ("me", "confirm-totp", "me_totp_confirm"),
    ("me", "send-verification", "me_verify_send"),
    ("me", "confirm-verification", "me_verify_confirm"),
    ("orgs", "list", "orgs_list"),
    ("orgs", "create", "orgs_create"),
    ("orgs", "create-app", "projects_create_org_app"),
    ("orgs", "get", "orgs_get_one"),
    ("orgs", "update", "orgs_update"),
    ("orgs", "delete", "orgs_remove"),
    ("orgs", "members", "members_list"),
    ("orgs", "add-member", "members_add"),
    ("orgs", "set-member-roles", "members_set_roles"),
    ("orgs", "remove-member", "members_remove"),
    ("projects", "list", "projects_list_projects"),
    ("projects", "create", "projects_create_project"),
    ("projects", "get", "projects_get_project"),
    ("projects", "update", "projects_update_project"),
    ("projects", "delete", "projects_delete_project"),
    ("projects", "members", "projects_list_project_members"),
    ("projects", "set-member-role", "projects_set_project_member"),
    ("projects", "remove-member", "projects_remove_project_member"),
    ("projects", "list-apps", "projects_list_apps"),
    ("projects", "create-app", "projects_create_app"),
    ("registration-tokens", "list", "registration_tokens_list"),
    ("registration-tokens", "create", "registration_tokens_create"),
    ("registration-tokens", "revoke", "registration_tokens_revoke"),
    ("roles", "list", "roles_list"),
    ("roles", "create", "roles_create"),
    ("roles", "permissions", "roles_permissions"),
    ("roles", "get", "roles_get_one"),
    ("roles", "update", "roles_update"),
    ("roles", "delete", "roles_remove"),
    ("roles", "assignees", "roles_assignees"),
    ("roles", "assign", "roles_assign"),
    ("roles", "unassign", "roles_unassign"),
    ("scim-tokens", "list", "scim_tokens_list"),
    ("scim-tokens", "create", "scim_tokens_create"),
    ("scim-tokens", "revoke", "scim_tokens_revoke"),
    ("setup-links", "list", "setup_links_list"),
    ("setup-links", "create", "setup_links_create"),
    ("setup-links", "revoke", "setup_links_revoke"),
    ("service-accounts", "list", "principals_list_sa"),
    ("service-accounts", "create", "principals_create_sa"),
    ("service-accounts", "get", "principals_get_sa"),
    ("service-accounts", "update", "principals_update_sa"),
    ("service-accounts", "delete", "principals_delete_sa"),
    ("service-accounts", "tokens", "principals_list_tokens"),
    ("service-accounts", "create-token", "principals_create_token"),
    ("service-accounts", "revoke-token", "principals_revoke_token"),
    ("system", "list-tenants", "system_list"),
    ("system", "create-tenant", "system_create"),
    ("system", "get-tenant", "system_get_one"),
    ("system", "update-tenant", "system_update"),
    ("system", "delete-tenant", "system_remove"),
    ("system", "impersonate", "impersonation_start_platform"),
    ("system", "list-impersonators", "impersonation_list_platform_impersonators"),
    ("system", "grant-impersonator", "impersonation_grant_platform"),
    ("system", "revoke-impersonator", "impersonation_revoke_platform"),
    ("teams", "list", "teams_list"),
    ("teams", "create", "teams_create"),
    ("teams", "get", "teams_get_one"),
    ("teams", "update", "teams_update"),
    ("teams", "delete", "teams_remove"),
    ("teams", "members", "teams_members"),
    ("teams", "add-member", "teams_add_member"),
    ("teams", "remove-member", "teams_remove_member"),
    ("tenant", "get", "tenant_get_tenant"),
    ("tenant", "update", "tenant_update_tenant"),
    ("tenant", "settings", "tenant_get_settings"),
    ("tenant", "set-settings", "tenant_put_settings"),
    ("tenant", "providers", "tenant_list_providers"),
    ("tenant", "set-provider", "tenant_put_provider"),
    ("tenant", "delete-provider", "tenant_delete_provider"),
    ("tenant", "test-provider", "tenant_test_provider"),
    ("users", "list", "users_list"),
    ("users", "create", "users_create"),
    ("users", "get", "users_get_one"),
    ("users", "update", "users_update"),
    ("users", "delete", "users_remove"),
    ("users", "set-state", "users_set_state"),
    ("users", "set-password", "users_set_password"),
    ("users", "invite", "users_invite"),
    ("users", "unlock", "users_unlock"),
    ("users", "reset-mfa", "users_reset_mfa"),
    ("users", "credentials", "users_list_credentials"),
    ("users", "remove-credential", "users_remove_credential"),
    ("users", "identities", "users_identities"),
    ("users", "memberships", "users_memberships"),
    ("users", "sessions", "users_sessions"),
    ("users", "end-session", "users_end_session"),
    ("users", "end-sessions", "users_end_sessions"),
    ("users", "tokens", "users_tokens"),
    ("users", "revoke-token", "users_revoke_token"),
];

/// A request failed, or the server refused it.
const FAILED: i32 = 1;
/// The command line is wrong.
const USAGE: i32 = 2;

/// Whether `first` (the binary's first argument) starts a management command.
pub fn handles(first: &str) -> bool {
    matches!(first, "help" | "-h" | "--help" | "api") || first.starts_with("--") || COMMANDS.iter().any(|(g, _, _)| *g == first)
}

/// Runs the command line `args` (without the binary's name) and returns the
/// exit code: 0, [`FAILED`] or [`USAGE`].
pub async fn run(args: &[String], env: Env<'_>, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match dispatch(args, env, out).await {
        Ok(()) => 0,
        Err((code, msg)) => {
            let _ = writeln!(err, "oauthz: {msg}");
            code
        }
    }
}

type Failure = (i32, String);

fn usage(msg: impl Into<String>) -> Failure {
    (USAGE, msg.into())
}

fn failed(msg: impl Into<String>) -> Failure {
    (FAILED, msg.into())
}

/// One operation of the API, as the command line needs it.
#[derive(Debug, Default)]
struct Op {
    method: String,
    path: String,
    summary: String,
    /// Path parameters, in order: the positional arguments.
    args: Vec<String>,
    /// Query parameters: name → JSON type.
    query: BTreeMap<String, String>,
    /// Request body fields (name → JSON type, empty when the schema gives
    /// none), or `None` when the operation takes no body.
    body: Option<BTreeMap<String, String>>,
}

impl Op {
    fn pages(&self) -> bool {
        ["after", "offset", "before_seq"].iter().any(|k| self.query.contains_key(*k))
    }
}

/// The JSON type a schema names, ignoring `null`; empty when it names none.
fn kind(schema: &Value) -> String {
    match &schema["type"] {
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).find(|t| *t != "null").unwrap_or_default().to_owned(),
        t => t.as_str().unwrap_or_default().to_owned(),
    }
}

/// Every operation of `spec`, by operation id.
fn operations(spec: &Value) -> BTreeMap<String, Op> {
    let mut ops = BTreeMap::new();
    for (path, item) in spec["paths"].as_object().into_iter().flatten() {
        for (method, o) in item.as_object().into_iter().flatten() {
            let mut op =
                Op { method: method.to_uppercase(), path: path.clone(), summary: o["summary"].as_str().unwrap_or_default().to_owned(), ..Op::default() };
            for p in o["parameters"].as_array().into_iter().flatten() {
                let p = match p["$ref"].as_str().and_then(|r| r.strip_prefix("#/components/parameters/")) {
                    Some(name) => &spec["components"]["parameters"][name],
                    None => p,
                };
                let name = p["name"].as_str().unwrap_or_default().to_owned();
                if p["in"] == "path" {
                    op.args.push(name);
                } else {
                    op.query.insert(name, kind(&p["schema"]));
                }
            }
            if let Some(schema) = o["requestBody"]["content"].get("application/json").map(|c| &c["schema"]) {
                op.body = Some(schema["properties"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), kind(v))).collect());
            }
            ops.insert(o["operationId"].as_str().unwrap_or_default().to_owned(), op);
        }
    }
    ops
}

/// The value of option `--name raw` for a field of type `kind`. An array
/// field takes a JSON array, or one item per option (`prev` holds the items
/// so far); a field of no known type takes JSON, or else the text.
fn value(kind: &str, raw: &str, prev: Option<Value>) -> Result<Value, String> {
    match kind {
        "string" => Ok(Value::String(raw.to_owned())),
        "boolean" => raw.parse().map(Value::Bool).map_err(|_| format!("expects true or false, not {raw:?}")),
        "integer" => match serde_json::from_str::<serde_json::Number>(raw) {
            Ok(n) if n.is_i64() || n.is_u64() => Ok(Value::Number(n)),
            _ => Err(format!("expects a whole number, not {raw:?}")),
        },
        "number" => serde_json::from_str(raw).map(Value::Number).map_err(|_| format!("expects a number, not {raw:?}")),
        "array" => {
            // Repeated options add up, whether each holds one item or a JSON array.
            let mut items = match prev {
                Some(Value::Array(items)) => items,
                _ => Vec::new(),
            };
            match serde_json::from_str(raw) {
                Ok(Value::Array(more)) => items.extend(more),
                _ => items.push(Value::String(raw.to_owned())),
            }
            Ok(Value::Array(items))
        }
        _ => Ok(serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned()))),
    }
}

/// A command's arguments and options.
#[derive(Debug, Default)]
struct Call {
    args: Vec<String>,
    query: Vec<(String, String)>,
    fields: Map<String, Value>,
    data: Option<String>,
    paginate: bool,
    help: bool,
}

/// Parses the words after the command against `op`. Options may come in
/// any order, as `--name value` or `--name=value`, with `-` for `_` in
/// names; `--` ends them.
fn parse(op: &Op, words: &[String]) -> Result<Call, String> {
    let mut c = Call::default();
    let mut words = words.iter();
    let mut options = true;
    while let Some(w) = words.next() {
        match w.as_str() {
            "--" if options => options = false,
            "-h" | "--help" if options => c.help = true,
            "--paginate" if options => c.paginate = true,
            w if options && w.starts_with("--") => {
                let (name, inline) = match w[2..].split_once('=') {
                    Some((name, v)) => (name, Some(v.to_owned())),
                    None => (&w[2..], None),
                };
                let raw = match inline {
                    Some(v) => v,
                    None => words.next().cloned().ok_or_else(|| format!("--{name} needs a value"))?,
                };
                let key = name.replace('-', "_");
                match &op.body {
                    _ if op.query.contains_key(&key) => {
                        // Checked like a body field, sent as written.
                        value(&op.query[&key], &raw, None).map_err(|e| format!("--{name} {e}"))?;
                        c.query.push((key, raw));
                    }
                    Some(_) if key == "data" => c.data = Some(raw),
                    Some(fields) => {
                        let v = value(fields.get(&key).map_or("", String::as_str), &raw, c.fields.remove(&key)).map_err(|e| format!("--{name} {e}"))?;
                        c.fields.insert(key, v);
                    }
                    None => return Err(format!("unknown option --{name}")),
                }
            }
            w => c.args.push(w.to_owned()),
        }
    }
    if !c.help && c.args.len() != op.args.len() {
        return Err(match op.args.len() {
            0 => format!("takes no arguments, got {:?}", c.args[0]),
            n => format!("expects {n} argument(s) ({}), got {}", placeholders(op), c.args.len()),
        });
    }
    if c.paginate && !op.pages() {
        return Err("--paginate: this command does not page".into());
    }
    Ok(c)
}

fn placeholders(op: &Op) -> String {
    op.args.iter().map(|a| format!("<{a}>")).collect::<Vec<_>>().join(" ")
}

/// The request body: `--data` (JSON, `@file` or `@-` for `stdin`), with
/// the field options set over it.
fn body(c: &Call, stdin: &mut dyn std::io::Read) -> Result<Value, String> {
    let mut body = match c.data.as_deref() {
        None => Map::new(),
        Some(data) => {
            let text = match data.strip_prefix('@') {
                Some("-") => {
                    let mut s = String::new();
                    stdin.read_to_string(&mut s).map_err(|e| format!("--data @-: {e}"))?;
                    s
                }
                Some(path) => std::fs::read_to_string(path).map_err(|e| format!("--data @{path}: {e}"))?,
                None => data.to_owned(),
            };
            match serde_json::from_str(&text) {
                Ok(Value::Object(m)) => m,
                _ => return Err("--data must be a JSON object".into()),
            }
        }
    };
    body.extend(c.fields.clone());
    Ok(Value::Object(body))
}

/// The settings that say where to send requests and how.
#[derive(Debug, Default)]
struct Target {
    url: Option<String>,
    token_file: Option<String>,
    ca_file: Option<String>,
    cert_file: Option<String>,
    key_file: Option<String>,
    resolve: Vec<(String, IpAddr)>,
}

/// Splits the options before the group off `args`.
fn target(args: &[String]) -> Result<(Target, &[String]), Failure> {
    let mut t = Target::default();
    let mut i = 0;
    while let Some(flag) = args.get(i).filter(|a| a.starts_with("--") && !matches!(a.as_str(), "--help")) {
        let v = args.get(i + 1).cloned().ok_or_else(|| usage(format!("{flag} needs a value")))?;
        match flag.as_str() {
            "--url" => t.url = Some(v),
            "--token-file" => t.token_file = Some(v),
            "--ca-file" => t.ca_file = Some(v),
            "--cert-file" => t.cert_file = Some(v),
            "--key-file" => t.key_file = Some(v),
            "--resolve" => {
                let bad = || usage(format!("--resolve expects HOST:ADDRESS, not {v:?}"));
                let (host, addr) = v.split_once(':').ok_or_else(bad)?;
                t.resolve.push((host.to_ascii_lowercase(), addr.parse().map_err(|_| bad())?));
            }
            _ => return Err(usage(format!("unknown option {flag} (run `oauthz help`)"))),
        }
        i += 2;
    }
    Ok((t, &args[i..]))
}

/// An HTTP client for the tenant at `t.url` (or `OAUTHZ_URL`).
struct Client {
    http: reqwest::Client,
    base: url::Url,
    token: Option<String>,
}

impl Client {
    fn new(t: &Target, env: Env<'_>) -> Result<Self, Failure> {
        let var = |k: &str| env(k).filter(|v| !v.is_empty());
        let raw = t
            .url
            .clone()
            .or_else(|| var("OAUTHZ_URL"))
            .ok_or_else(|| usage("set OAUTHZ_URL (or --url) to the tenant's URL, e.g. https://acme.auth.example.com"))?;
        let base = url::Url::parse(&raw).map_err(|e| usage(format!("{raw:?} is not a URL: {e}")))?;
        let host = base.host_str().unwrap_or_default().to_owned();
        // Where the connection goes: an IP literal is dialled as it is (the
        // HTTP client never resolves it, so `--resolve` cannot change it); for
        // a name, a `--resolve` override wins (the last one for the name, as
        // the HTTP client keeps it), even for localhost.
        let overridden = t.resolve.iter().rev().find(|(h, _)| *h == host).map(|(_, addr)| *addr);
        // A localhost name without an override is pinned to the loopback
        // addresses (RFC 6761) rather than left to the system resolver, which
        // could map it to a remote host and receive the token in the clear.
        let pinned = matches!(base.host(), Some(url::Host::Domain(_))) && overridden.is_none() && (host == "localhost" || host.ends_with(".localhost"));
        let loopback = match (base.host(), overridden) {
            (Some(url::Host::Ipv4(ip)), _) => ip.is_loopback(),
            (Some(url::Host::Ipv6(ip)), _) => ip.is_loopback(),
            (_, Some(addr)) => addr.is_loopback(),
            (_, None) => pinned,
        };
        match base.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => return Err(usage(format!("refusing to send a token over plain http to {host}: use https (plain http is allowed only to this machine)"))),
            s => return Err(usage(format!("{raw:?}: the URL must be https, not {s}"))),
        }
        let token_file = t.token_file.clone().or_else(|| var("OAUTHZ_TOKEN_FILE"));
        let token = match token_file {
            Some(path) => Some(std::fs::read_to_string(&path).map_err(|e| usage(format!("cannot read the token file {path}: {e}")))?.trim().to_owned()),
            None => var("OAUTHZ_TOKEN"),
        };
        let policy = oauthz_tls::Policy::from_vars(var).map_err(|e| usage(e.to_string()))?;
        // A client certificate for servers that require one (mutual TLS,
        // the server's default).
        let file = |opt: &Option<String>, name: &str| opt.clone().or_else(|| var(name)).map(std::path::PathBuf::from);
        let files = crate::config::ClientTlsFiles {
            ca_file: file(&t.ca_file, "OAUTHZ_CA_FILE"),
            cert_file: file(&t.cert_file, "OAUTHZ_CERT_FILE"),
            key_file: file(&t.key_file, "OAUTHZ_KEY_FILE"),
        };
        if files.cert_file.is_some() != files.key_file.is_some() {
            return Err(usage("set both OAUTHZ_CERT_FILE and OAUTHZ_KEY_FILE (or --cert-file and --key-file), or neither"));
        }
        let tls = crate::client_tls::ClientTls::load(&files, policy).and_then(|tls| tls.config(None)).map_err(|e| usage(format!("{e:#}")))?;
        let mut http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("oauthz-cli/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(std::time::Duration::from_secs(10));
        // A proxy (HTTP_PROXY) would carry a plain http token in the clear off
        // this machine, and would resolve the host itself, ignoring `--resolve`
        // and the localhost pin.
        if base.scheme() == "http" || overridden.is_some() || pinned {
            http = http.no_proxy();
        }
        for (h, addr) in &t.resolve {
            http = http.resolve(h, std::net::SocketAddr::new(*addr, 0));
        }
        if pinned {
            let loopbacks = [std::net::SocketAddr::from(([127, 0, 0, 1], 0)), std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))];
            http = http.resolve_to_addrs(&host, &loopbacks);
        }
        // Fails only when the TLS backend cannot start; the configuration is a
        // checked rustls one.
        let http = http.build().expect("an HTTP client from a checked TLS configuration");
        Ok(Self { http, base, token })
    }

    /// The URL of `path` (an API path, its `{parameters}` filled from `args`
    /// in order) under the base URL, which may carry a path prefix.
    fn url(&self, path: &str, args: &[String], query: &[(String, String)]) -> url::Url {
        let mut u = self.base.clone();
        {
            // `new` accepts only http(s) URLs, which always have a path.
            let mut segments = u.path_segments_mut().expect("an http(s) URL");
            segments.pop_if_empty();
            let mut args = args.iter();
            for s in path.split('/').filter(|s| !s.is_empty()) {
                segments.push(if s.starts_with('{') { args.next().map_or("", String::as_str) } else { s });
            }
        }
        u.set_query(None);
        if !query.is_empty() {
            u.query_pairs_mut().extend_pairs(query);
        }
        u
    }

    /// Sends a request. A successful response that is not JSON (the audit
    /// export's NDJSON, of any size) goes straight to `stream` when one is
    /// given, as it arrives, instead of being held in memory.
    async fn send(&self, method: &str, url: url::Url, body: Option<&Value>, stream: Option<&mut dyn Write>) -> Result<Reply, Failure> {
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| usage(format!("{method:?} is not an HTTP method")))?;
        let mut req = self.http.request(method, url.clone());
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let mut res = req.send().await.map_err(|e| failed(format!("{url}: {}", chain(&e))))?;
        let status = res.status().as_u16();
        let header = |name| res.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        // JSON is `application/json` or a `+json` type (problem documents),
        // not NDJSON, which is a stream of documents.
        let json = header(reqwest::header::CONTENT_TYPE).is_some_and(|v| {
            let essence = v.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
            essence == "application/json" || essence.ends_with("+json")
        });
        let location = header(reqwest::header::LOCATION);
        let lost = |e: reqwest::Error| failed(format!("{url}: {}", chain(&e)));
        if let Some(out) = stream.filter(|_| (200..300).contains(&status) && !json) {
            while let Some(chunk) = res.chunk().await.map_err(lost)? {
                out.write_all(&chunk).map_err(|e| failed(e.to_string()))?;
            }
            return Ok(Reply { status, json, location, body: Vec::new() });
        }
        let body = res.bytes().await.map_err(lost)?.into();
        Ok(Reply { status, json, location, body })
    }
}

/// An error and its causes, which name what actually went wrong (refused
/// connection, certificate, handshake).
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        s = format!("{s}: {c}");
        cause = c.source();
    }
    s
}

#[derive(Debug)]
struct Reply {
    status: u16,
    json: bool,
    /// Where a redirect points.
    location: Option<String>,
    /// Empty when the body went to the output as it arrived.
    body: Vec<u8>,
}

impl Reply {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The server's refusal: status, title, detail and code of a problem
    /// document, else the status and the body.
    fn refusal(&self, authenticated: bool) -> Failure {
        let p: Value = serde_json::from_slice(&self.body).unwrap_or_default();
        let mut msg = match (p["title"].as_str(), p["detail"].as_str()) {
            (Some(title), Some(detail)) => format!("{} {title}: {detail}", self.status),
            _ => format!("{} {}", self.status, String::from_utf8_lossy(&self.body).trim()),
        };
        if let Some(code) = p["type"].as_str().and_then(|t| t.rsplit('/').next()) {
            msg = format!("{msg} ({code})");
        }
        if let Some(to) = &self.location {
            // With mutual TLS on, the plain listener sends every request to HTTPS.
            msg = format!("{} redirected to {to}; the CLI does not follow redirects, so the token is not sent there: use that URL", self.status);
        }
        if self.status == 401 && !authenticated {
            msg = format!("{msg}; set OAUTHZ_TOKEN or OAUTHZ_TOKEN_FILE to a personal or service-account token");
        }
        failed(msg)
    }

    fn write(&self, out: &mut dyn Write) -> std::io::Result<()> {
        match serde_json::from_slice::<Value>(&self.body) {
            Ok(v) if self.json => writeln!(out, "{v:#}"),
            _ => out.write_all(&self.body),
        }
    }
}

async fn dispatch(args: &[String], env: Env<'_>, out: &mut dyn Write) -> Result<(), Failure> {
    let (t, args) = target(args)?;
    let spec: Value = serde_json::from_str(crate::routes::OPENAPI).expect("the bundled openapi.json is JSON");
    let ops = operations(&spec);
    let Some(group) = args.first().map(String::as_str).filter(|g| !matches!(*g, "help" | "-h" | "--help")) else {
        return write(out, &overview());
    };
    let rest = &args[1..];
    if group == "api" {
        return raw(&t, env, rest, out).await;
    }
    let commands: Vec<_> = COMMANDS.iter().filter(|(g, _, _)| *g == group).collect();
    if commands.is_empty() {
        return Err(usage(format!("unknown command {group:?} (run `oauthz help`)")));
    }
    let Some(name) = rest.first().map(String::as_str).filter(|n| !matches!(*n, "help" | "-h" | "--help")) else {
        let mut s = format!("Usage: oauthz {group} <command> [arguments] [options]\n\nCommands:\n");
        for (_, n, id) in &commands {
            s.push_str(&format!("  {n:<26}{}\n", ops[*id].summary));
        }
        s.push_str(&format!("\nRun `oauthz {group} <command> --help` for a command's arguments and options.\n"));
        return write(out, &s);
    };
    let Some((_, _, id)) = commands.iter().find(|(_, n, _)| *n == name) else {
        return Err(usage(format!("unknown command {group} {name:?} (run `oauthz {group}`)")));
    };
    let op = &ops[*id];
    let c = parse(op, &rest[1..]).map_err(|e| usage(format!("{group} {name}: {e}")))?;
    if c.help {
        return write(out, &help(group, name, op));
    }
    let body = op.body.as_ref().map(|_| body(&c, &mut std::io::stdin())).transpose().map_err(usage)?;
    let client = Client::new(&t, env)?;
    let mut query = c.query;
    let first = client.send(&op.method, client.url(&op.path, &c.args, &query), body.as_ref(), (!c.paginate).then_some(&mut *out)).await?;
    if !first.ok() {
        return Err(first.refusal(client.token.is_some()));
    }
    if !c.paginate {
        return first.write(out).map_err(|e| failed(e.to_string()));
    }
    // Every page, as one response: the list holds every page's items.
    let mut all: Value = serde_json::from_slice(&first.body).map_err(|e| failed(format!("the response is not JSON: {e}")))?;
    let Some(key) = all.as_object().and_then(|o| o.iter().find(|(_, v)| v.is_array())).map(|(k, _)| k.clone()) else {
        return Err(failed("the response holds no list to page through"));
    };
    let start: u64 = query.iter().find(|(k, _)| k == "offset").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    let mut items = all[&key].as_array().cloned().unwrap_or_default();
    let mut page = all.clone();
    // The first request's own cursor counts too: a page that points back to it repeats it.
    let mut asked: std::collections::BTreeSet<(&str, String)> =
        query.iter().filter_map(|(k, v)| ["after", "before_seq", "offset"].into_iter().find(|p| p == k).map(|p| (p, v.clone()))).collect();
    loop {
        let seen = start + items.len() as u64;
        let got = page[&key].as_array().map_or(0, Vec::len);
        // The cursor (`next`), the audit log's sequence cursor, or the offset.
        let next = match (page["next"].as_str(), page["next_before_seq"].as_i64()) {
            (Some(cursor), _) => ("after", cursor.to_owned()),
            (None, Some(seq)) => ("before_seq", seq.to_string()),
            _ if got > 0 && page["total"].as_u64().is_some_and(|total| total > seen) => ("offset", seen.to_string()),
            _ => break,
        };
        if !asked.insert(next.clone()) {
            return Err(failed(format!("the server sent the same page again ({}={})", next.0, next.1)));
        }
        query.retain(|(k, _)| k != next.0);
        query.push((next.0.to_owned(), next.1));
        let r = client.send(&op.method, client.url(&op.path, &c.args, &query), None, None).await?;
        if !r.ok() {
            return Err(r.refusal(client.token.is_some()));
        }
        page = serde_json::from_slice(&r.body).map_err(|e| failed(format!("the response is not JSON: {e}")))?;
        let Some(more) = page[&key].as_array() else {
            return Err(failed(format!("a page holds no {key:?} list")));
        };
        items.extend(more.iter().cloned());
    }
    all[&key] = Value::Array(items);
    for done in ["next", "next_before_seq"] {
        if all.get(done).is_some() {
            all[done] = Value::Null;
        }
    }
    write(out, &format!("{all:#}\n"))
}

/// `oauthz api METHOD PATH [--data …] [--field value …]`: any request, for
/// what the commands do not cover. Fields go in the query of a GET or
/// DELETE and in the JSON body of the other methods.
async fn raw(t: &Target, env: Env<'_>, words: &[String], out: &mut dyn Write) -> Result<(), Failure> {
    const HELP: &str = "Usage: oauthz api <METHOD> <PATH> [--data JSON|@file|@-] [--field value ...]

Sends any request to the management API, e.g. `oauthz api GET /api/v1/users --q ann`.
Fields go in the query of a GET, HEAD or DELETE and in the JSON body of other methods.
";
    // Every option is a field (`op.body` takes any name) until the method says where it goes.
    let op = Op { body: Some(BTreeMap::new()), ..Op::default() };
    let mut c = parse(&op, words.get(2..).unwrap_or_default()).map_err(|e| usage(format!("api: {e}")))?;
    let (Some(method), Some(path)) = (words.first(), words.get(1)) else {
        return if words.first().is_some_and(|w| w == "--help" || w == "-h") {
            write(out, HELP)
        } else {
            Err(usage("api: expects a method and a path, e.g. `oauthz api GET /api/v1/users`"))
        };
    };
    if c.help {
        return write(out, HELP);
    }
    let method = method.to_ascii_uppercase();
    let in_query = matches!(method.as_str(), "GET" | "HEAD" | "DELETE");
    if in_query {
        if c.data.is_some() {
            return Err(usage(format!("api: {method} takes no body: give fields as options")));
        }
        c.query = c.fields.iter().map(|(k, v)| (k.clone(), v.as_str().map_or_else(|| v.to_string(), str::to_owned))).collect();
    }
    let body = (!in_query).then(|| body(&c, &mut std::io::stdin())).transpose().map_err(usage)?;
    let client = Client::new(t, env)?;
    let mut url = client.url("", &[], &[]);
    let (p, q) = path.split_once('?').unwrap_or((path, ""));
    // A leading `//` would name another host: the path stays under the base URL.
    url.set_path(&format!("{}/{}", url.path().trim_end_matches('/'), p.trim_start_matches('/')));
    url.set_query(Some(q).filter(|q| !q.is_empty()));
    if !c.query.is_empty() {
        url.query_pairs_mut().extend_pairs(&c.query);
    }
    let r = client.send(&method, url, body.as_ref(), Some(&mut *out)).await?;
    if !r.ok() {
        return Err(r.refusal(client.token.is_some()));
    }
    r.write(out).map_err(|e| failed(e.to_string()))
}

fn write(out: &mut dyn Write, s: &str) -> Result<(), Failure> {
    out.write_all(s.as_bytes()).map_err(|e| failed(e.to_string()))
}

fn overview() -> String {
    let mut groups: Vec<&str> = COMMANDS.iter().map(|(g, _, _)| *g).collect();
    groups.dedup();
    format!(
        "Usage: oauthz <command>

Server:
  serve                 run the server (the default)
  healthcheck           exit 0 when the local server is ready
  rekey                 re-seal stored secrets under the current master key
  bootstrap-token       print the first-start super-admin token
  version               print the version

Management API:
  oauthz [options] <group> <command> [arguments] [--field value ...]
  oauthz [options] api <METHOD> <PATH> [--data JSON|@file|@-] [--field value ...]

Groups: {}

Options (before the group):
  --url URL             the tenant's URL (default: OAUTHZ_URL)
  --token-file PATH     a file holding the token (default: OAUTHZ_TOKEN_FILE, else OAUTHZ_TOKEN)
  --ca-file PATH        extra CA certificates, PEM (default: OAUTHZ_CA_FILE)
  --cert-file PATH      a client certificate for mutual TLS, PEM (default: OAUTHZ_CERT_FILE)
  --key-file PATH       its private key, PEM (default: OAUTHZ_KEY_FILE)
  --resolve HOST:ADDR   connect to ADDR for HOST, skipping DNS

Run `oauthz <group>` for its commands, `oauthz <group> <command> --help` for one command.
Responses are printed as JSON; errors go to standard error with exit code 1 (2 for a wrong command line).
",
        groups.join(", ")
    )
}

fn help(group: &str, name: &str, op: &Op) -> String {
    let args = placeholders(op);
    let mut s = format!("Usage: oauthz {group} {name}{}{} [options]\n\n", if args.is_empty() { "" } else { " " }, args);
    s.push_str(&format!("{} ({} {})\n", op.summary, op.method, op.path));
    let option = |name: &str, kind: &str| format!("  --{name} {}\n", if kind.is_empty() { "JSON" } else { kind });
    if !op.query.is_empty() {
        s.push_str("\nQuery options:\n");
        for (name, kind) in &op.query {
            s.push_str(&option(name, kind));
        }
    }
    if let Some(fields) = &op.body {
        s.push_str("\nRequest body (fields not listed here are sent too; values are JSON, or else text):\n");
        for (name, kind) in fields {
            s.push_str(&option(name, kind));
        }
        s.push_str("  --data JSON|@file|@-  the whole body; field options are set over it\n");
    }
    if op.pages() {
        s.push_str("\n  --paginate            fetch every page and print them as one list\n");
    }
    s
}

#[cfg(test)]
mod internal_tests {
    use super::*;

    fn spec() -> Value {
        serde_json::from_str(crate::routes::OPENAPI).unwrap()
    }

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    /// Every operation has exactly one command, and every command an
    /// operation: a new route fails here until it is named.
    #[test]
    fn every_operation_has_a_command() {
        let ops = operations(&spec());
        let mut named = std::collections::BTreeSet::new();
        for (g, n, id) in COMMANDS {
            assert!(ops.contains_key(*id), "{g} {n}: no operation {id}");
            assert!(named.insert(*id), "{id} has two commands");
            assert_eq!(COMMANDS.iter().filter(|(g2, n2, _)| g2 == g && n2 == n).count(), 1, "{g} {n} is listed twice");
            assert!(!handles_server_command(g), "{g} shadows a server command");
        }
        let missing: Vec<_> = ops.keys().filter(|id| !named.contains(id.as_str())).collect();
        assert!(missing.is_empty(), "operations without a command: {missing:?}");
        // A group's commands are listed together.
        let mut groups: Vec<&str> = COMMANDS.iter().map(|(g, _, _)| *g).collect();
        groups.dedup();
        let distinct: std::collections::BTreeSet<_> = groups.iter().collect();
        assert_eq!(groups.len(), distinct.len(), "{groups:?}");
        // No option a command could take is one of the CLI's own.
        for op in ops.values() {
            for name in op.query.keys().chain(op.body.iter().flat_map(|b| b.keys())) {
                assert!(!["data", "paginate", "help"].contains(&name.as_str()), "{} {}: --{name}", op.method, op.path);
            }
        }
    }

    fn handles_server_command(g: &str) -> bool {
        ["serve", "healthcheck", "rekey", "bootstrap-token", "version"].contains(&g)
    }

    #[test]
    fn operations_are_read_from_the_spec() {
        let ops = operations(&spec());
        let apps = &ops["projects_list_apps"];
        assert_eq!((apps.method.as_str(), apps.path.as_str(), apps.summary.as_str()), ("GET", "/api/v1/projects/{id}/apps", "List apps"));
        assert_eq!(apps.args, ["id"]);
        assert_eq!(apps.query.get("after").map(String::as_str), Some("string"));
        assert_eq!(apps.query.get("limit").map(String::as_str), Some("integer"));
        assert!(apps.body.is_none() && apps.pages());
        let update = &ops["users_update"];
        let body = update.body.as_ref().unwrap();
        assert_eq!(body["email_verified"], "boolean");
        assert_eq!(body["metadata"], "");
        assert!(!update.pages());
        assert_eq!(kind(&serde_json::json!({"type": ["null", "array"]})), "array");
        assert_eq!(kind(&serde_json::json!({})), "");
    }

    #[test]
    fn option_values_follow_the_field_type() {
        assert_eq!(value("string", "123", None), Ok(Value::from("123")));
        assert_eq!(value("boolean", "true", None), Ok(Value::Bool(true)));
        assert!(value("boolean", "yes", None).unwrap_err().contains("true or false"));
        assert_eq!(value("integer", "42", None), Ok(Value::from(42)));
        assert_eq!(value("integer", "-3", None), Ok(Value::from(-3)));
        assert_eq!(value("integer", "1.5", None), Err("expects a whole number, not \"1.5\"".into()));
        assert_eq!(value("number", "1.5", None), Ok(Value::from(1.5)));
        assert!(value("number", "x", None).unwrap_err().contains("a number"));
        // Repeated options add up, whatever their form and order.
        assert_eq!(value("array", r#"["a","b"]"#, Some(Value::from(vec!["z"]))), Ok(Value::from(vec!["z", "a", "b"])));
        assert_eq!(value("array", r#"["a","b"]"#, None), Ok(Value::from(vec!["a", "b"])));
        let one = value("array", "a", Some(Value::Null)).unwrap();
        assert_eq!(value("array", "b", Some(one)), Ok(Value::from(vec!["a", "b"])));
        assert_eq!(value("", r#"{"k":1}"#, None), Ok(serde_json::json!({"k": 1})));
        assert_eq!(value("", "plain text", None), Ok(Value::from("plain text")));
    }

    #[test]
    fn command_lines_are_parsed() {
        let ops = operations(&spec());
        let c = parse(&ops["users_update"], &words("u1 --display-name Ann --email_verified=true --metadata {\"a\":1}")).unwrap();
        assert_eq!(c.args, ["u1"]);
        assert_eq!(Value::Object(c.fields), serde_json::json!({"display_name": "Ann", "email_verified": true, "metadata": {"a": 1}}));
        let c = parse(&ops["teams_list"], &words("--q ann --limit 5 --paginate")).unwrap();
        assert_eq!(c.query, [("q".to_owned(), "ann".to_owned()), ("limit".to_owned(), "5".to_owned())]);
        assert!(c.paginate);
        // `--` ends the options: what follows is an argument even if it looks like one.
        assert_eq!(parse(&ops["users_get_one"], &words("-- --odd")).unwrap().args, ["--odd"]);
        assert!(parse(&ops["users_get_one"], &words("--help")).unwrap().help);
        assert!(parse(&ops["users_get_one"], &words("-h")).unwrap().help);
        let c = parse(&ops["users_update"], &words("u1 --data {\"email\":\"a@b.c\"} --email d@e.f")).unwrap();
        assert_eq!(body(&c, &mut std::io::empty()).unwrap(), serde_json::json!({"email": "d@e.f"}));

        let e = |op: &str, s: &str| parse(&ops[op], &words(s)).unwrap_err();
        assert_eq!(e("users_get_one", ""), "expects 1 argument(s) (<id>), got 0");
        assert_eq!(e("users_get_one", "a b"), "expects 1 argument(s) (<id>), got 2");
        assert_eq!(e("users_get_one", "a --q x"), "unknown option --q");
        assert_eq!(e("keys_list", "extra"), "takes no arguments, got \"extra\"");
        assert_eq!(e("users_get_one", "a --data {}"), "unknown option --data");
        assert_eq!(e("users_update", "a --email"), "--email needs a value");
        assert_eq!(e("users_update", "a --email_verified maybe"), "--email_verified expects true or false, not \"maybe\"");
        assert_eq!(e("users_get_one", "a --paginate"), "--paginate: this command does not page");
        // Query options are checked against their type before anything is sent.
        assert_eq!(e("users_list", "--limit nope"), "--limit expects a whole number, not \"nope\"");
        assert!(parse(&ops["audit_list"], &words("--paginate --limit 5")).unwrap().paginate, "the audit log pages by sequence");
    }

    #[test]
    fn request_bodies_come_from_data_and_fields() {
        let call = |data: &str| Call { data: Some(data.to_owned()), ..Call::default() };
        let none = &mut std::io::empty();
        assert_eq!(body(&Call::default(), none).unwrap(), serde_json::json!({}));
        assert_eq!(body(&call("[1]"), none).unwrap_err(), "--data must be a JSON object");
        assert!(body(&call("@/nonexistent/body.json"), none).unwrap_err().starts_with("--data @/nonexistent/body.json: "));
        assert_eq!(body(&call("@-"), &mut &br#"{"name":"from stdin"}"#[..]).unwrap(), serde_json::json!({"name": "from stdin"}));
        assert!(body(&call("@-"), &mut &[0xff, 0xfe][..]).unwrap_err().starts_with("--data @-: "));
        let file = std::env::temp_dir().join(format!("oauthz-cli-body-{}.json", rand::random::<u32>()));
        std::fs::write(&file, r#"{"name":"from file"}"#).unwrap();
        assert_eq!(body(&call(&format!("@{}", file.display())), none).unwrap(), serde_json::json!({"name": "from file"}));
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn leading_options_say_where_requests_go() {
        let args = words("--url https://a.example --token-file /t --ca-file /ca --cert-file /c --key-file /k --resolve A.example:127.0.0.1 users list");
        let (t, rest) = target(&args).unwrap();
        assert_eq!((t.url.as_deref(), t.token_file.as_deref(), t.ca_file.as_deref()), (Some("https://a.example"), Some("/t"), Some("/ca")));
        assert_eq!((t.cert_file.as_deref(), t.key_file.as_deref()), (Some("/c"), Some("/k")));
        assert_eq!(t.resolve, [("a.example".to_owned(), "127.0.0.1".parse().unwrap())]);
        assert_eq!(rest, ["users", "list"]);
        assert_eq!(target(&words("--help")).unwrap().1, ["--help"]);
        let e = |s: &str| target(&words(s)).unwrap_err();
        assert_eq!(e("--url"), (USAGE, "--url needs a value".into()));
        assert_eq!(e("--frob x"), (USAGE, "unknown option --frob (run `oauthz help`)".into()));
        assert_eq!(e("--resolve a.example"), (USAGE, "--resolve expects HOST:ADDRESS, not \"a.example\"".into()));
        assert_eq!(e("--resolve a.example:nope"), (USAGE, "--resolve expects HOST:ADDRESS, not \"a.example:nope\"".into()));
    }

    #[test]
    fn urls_fill_parameters_and_keep_the_base_path() {
        let t = Target { url: Some("https://a.example/prefix/?x=1".into()), ..Target::default() };
        let client = Client::new(&t, &|_| None).unwrap();
        let u = client.url("/api/v1/orgs/{id}/members/{principal}", &["o 1".into(), "p/2".into()], &[("after".into(), "c&d".into())]);
        assert_eq!(u.as_str(), "https://a.example/prefix/api/v1/orgs/o%201/members/p%2F2?after=c%26d");
        assert_eq!(client.url("/api/v1/users", &[], &[]).as_str(), "https://a.example/prefix/api/v1/users");
    }

    #[test]
    fn tokens_go_only_over_https_or_to_this_machine() {
        let client =
            |url: &str, resolve: Vec<(String, IpAddr)>| Client::new(&Target { url: Some(url.into()), resolve, ..Target::default() }, &|_| None).map(|_| ());
        for ok in ["https://a.example", "http://localhost:8080", "http://auth.localhost", "http://127.0.0.1:1", "http://[::1]:1"] {
            assert_eq!(client(ok, vec![]), Ok(()), "{ok}");
        }
        assert_eq!(client("http://a.example", vec![("a.example".into(), "127.0.0.1".parse().unwrap())]), Ok(()));
        // The address the connection goes to counts, not the name: an override
        // of localhost, and the last override of a host, as the client keeps it.
        let remote = |h: &str| (h.to_owned(), "192.0.2.1".parse().unwrap());
        let local = |h: &str| (h.to_owned(), "127.0.0.1".parse().unwrap());
        assert!(client("http://localhost:8080", vec![remote("localhost")]).unwrap_err().1.starts_with("refusing"));
        assert!(client("http://a.localhost", vec![remote("a.localhost")]).unwrap_err().1.starts_with("refusing"));
        assert!(client("http://a.example", vec![local("a.example"), remote("a.example")]).unwrap_err().1.starts_with("refusing"));
        assert_eq!(client("http://a.example", vec![remote("a.example"), local("a.example"), remote("b.example")]), Ok(()));
        // An IP literal is dialled as it is: an override of it changes nothing.
        assert!(client("http://192.0.2.1", vec![local("192.0.2.1")]).unwrap_err().1.starts_with("refusing"));
        assert!(client("http://[2001:db8::1]", vec![local("2001:db8::1")]).unwrap_err().1.starts_with("refusing"));
        assert_eq!(client("http://127.0.0.1:1", vec![remote("127.0.0.1")]), Ok(()));
        let e = client("http://a.example", vec![("a.example".into(), "10.0.0.1".parse().unwrap())]).unwrap_err();
        assert!(e.1.starts_with("refusing to send a token over plain http to a.example"), "{e:?}");
        assert_eq!(client("ftp://a.example", vec![]).unwrap_err().1, "\"ftp://a.example\": the URL must be https, not ftp");
        assert!(client("not a url", vec![]).unwrap_err().1.starts_with("\"not a url\" is not a URL"));
        let none = Client::new(&Target::default(), &|_| None).err().unwrap();
        assert!(none.1.starts_with("set OAUTHZ_URL"), "{none:?}");
    }

    #[test]
    fn settings_come_from_options_over_the_environment() {
        let dir = std::env::temp_dir().join(format!("oauthz-cli-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = dir.join("token");
        std::fs::write(&token, "oaz_pat_file\n").unwrap();
        let token = token.display().to_string();
        let vars = |extra: &[(&str, &str)]| -> BTreeMap<String, String> {
            let mut v: BTreeMap<String, String> =
                [("OAUTHZ_URL", "https://env.example"), ("OAUTHZ_TOKEN", "oaz_pat_env")].iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
            v.extend(extra.iter().map(|(k, v)| ((*k).into(), (*v).into())));
            v
        };
        let client = |t: &Target, v: &BTreeMap<String, String>| Client::new(t, &|k| v.get(k).cloned());

        let c = client(&Target::default(), &vars(&[])).unwrap();
        assert_eq!((c.base.as_str(), c.token.as_deref()), ("https://env.example/", Some("oaz_pat_env")));
        let c = client(&Target::default(), &vars(&[("OAUTHZ_TOKEN_FILE", &token), ("OAUTHZ_TOKEN", "")])).unwrap();
        assert_eq!(c.token.as_deref(), Some("oaz_pat_file"), "the file, trimmed");
        let t = Target { url: Some("https://opt.example".into()), token_file: Some(token.clone()), ..Target::default() };
        let c = client(&t, &vars(&[("OAUTHZ_TOKEN_FILE", "/nonexistent")])).unwrap();
        assert_eq!((c.base.as_str(), c.token.as_deref()), ("https://opt.example/", Some("oaz_pat_file")));

        let e = client(&Target::default(), &vars(&[("OAUTHZ_TOKEN_FILE", "/nonexistent/token")])).err().unwrap();
        assert!(e.0 == USAGE && e.1.starts_with("cannot read the token file /nonexistent/token: "), "{e:?}");
        let e = client(&Target::default(), &vars(&[("OAUTHZ_PQC_MODE", "lax")])).err().unwrap();
        assert!(e.1.contains("OAUTHZ_PQC_MODE must be strict or loose"), "{e:?}");
        let e = client(&Target::default(), &vars(&[("OAUTHZ_CA_FILE", "/nonexistent/ca.pem")])).err().unwrap();
        assert!(e.1.contains("/nonexistent/ca.pem"), "{e:?}");
        let t = Target { ca_file: Some("/nonexistent/opt-ca.pem".into()), ..Target::default() };
        assert!(client(&t, &vars(&[])).err().unwrap().1.contains("/nonexistent/opt-ca.pem"));
        // A client certificate needs its key, and both are read.
        let e = client(&Target::default(), &vars(&[("OAUTHZ_CERT_FILE", "/nonexistent/cert.pem")])).err().unwrap();
        assert_eq!(e, (USAGE, "set both OAUTHZ_CERT_FILE and OAUTHZ_KEY_FILE (or --cert-file and --key-file), or neither".into()));
        let t = Target { key_file: Some("/nonexistent/key.pem".into()), ..Target::default() };
        assert!(client(&t, &vars(&[])).err().unwrap().1.starts_with("set both"));
        let t = Target { cert_file: Some("/nonexistent/cert.pem".into()), ..Target::default() };
        let e = client(&t, &vars(&[("OAUTHZ_KEY_FILE", "/nonexistent/key.pem")])).err().unwrap();
        assert!(e.1.contains("/nonexistent/cert.pem"), "{e:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refusals_name_the_status_and_the_problem() {
        let r = |status, body: &str| Reply { status, json: true, location: None, body: body.as_bytes().to_vec() };
        let p = r(404, r#"{"type":"https://oauthz.dev/problems/not_found","title":"Not Found","status":404,"detail":"no such user"}"#);
        assert_eq!(p.refusal(true), (FAILED, "404 Not Found: no such user (not_found)".into()));
        assert_eq!(r(502, "bad gateway\n").refusal(true), (FAILED, "502 bad gateway".into()));
        let unauth = r(401, r#"{"type":"https://oauthz.dev/problems/unauthorized","title":"Unauthorized","status":401,"detail":"a token is required"}"#);
        assert!(unauth.refusal(false).1.ends_with("; set OAUTHZ_TOKEN or OAUTHZ_TOKEN_FILE to a personal or service-account token"));
        assert!(!unauth.refusal(true).1.contains("OAUTHZ_TOKEN"));
        // A redirect (the plain listener under mutual TLS) is named, not followed.
        let moved = Reply { status: 308, json: false, location: Some("https://a.example:8443/api/v1/keys".into()), body: Vec::new() };
        assert_eq!(
            moved.refusal(true).1,
            "308 redirected to https://a.example:8443/api/v1/keys; the CLI does not follow redirects, so the token is not sent there: use that URL"
        );
        let mut out = Vec::new();
        Reply { status: 200, json: false, location: None, body: b"{\"a\":1}\n".to_vec() }.write(&mut out).unwrap();
        assert_eq!(out, b"{\"a\":1}\n", "only JSON responses are pretty-printed");
    }

    #[test]
    fn errors_name_their_causes() {
        #[derive(Debug)]
        struct Outer(std::fmt::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("outer")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        assert_eq!(chain(&Outer(std::fmt::Error)), "outer: an error occurred when formatting an argument");
        assert_eq!(chain(&std::fmt::Error), "an error occurred when formatting an argument");
    }
}
