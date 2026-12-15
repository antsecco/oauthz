import { useEffect, useState } from "react";
import { api, enc, qs } from "../lib/api";
import { items, useMe } from "../lib/me";
import { Alert, Badge, Button, Card, Check, Confirm, Copy, ErrorText, Field, Id, Loading, Modal, PageHead, SecretOnce, Table, Time, lines, useAction, useLoad } from "../components/ui";
import { BrandingEditor, FormModal, nul } from "./forms";
import { OrgSelect } from "./Orgs";
import { PlatformImpersonators } from "./Roles";
import { PlatformImpersonateButton } from "../components/Impersonation";

// ---------------------------------------------------------------------------
// Tenant settings

export function TenantSettings() {
  const settings = useLoad(() => api.get("/api/v1/tenant/settings"));
  return (
    <>
      <PageHead title="Sign-in & sessions" sub="How people sign in to this tenant, and how long their sessions and tokens last." />
      <ErrorText error={settings.error} />
      {settings.data ? <SettingsForm value={settings.data} onSaved={settings.reload} /> : settings.loading ? <Loading /> : null}
    </>
  );
}

/** The tenant's name, API access, retention and authorization detail types. */
export function GeneralSettings() {
  const tenant = useLoad(() => api.get("/api/v1/tenant"));
  const settings = useLoad(() => api.get("/api/v1/tenant/settings"));
  return (
    <>
      <PageHead title="General" sub="This tenant's name, API access, data retention and authorization detail types." />
      <ErrorText error={tenant.error ?? settings.error} />
      {tenant.data ? <TenantName tenant={tenant.data.tenant} reload={tenant.reload} /> : tenant.loading ? <Loading /> : null}
      {settings.data ? <ApiAccess value={settings.data} onSaved={settings.reload} /> : null}
      {settings.data ? <DetailTypes value={settings.data} onSaved={settings.reload} /> : null}
    </>
  );
}

export function TenantBranding() {
  const tenant = useLoad(() => api.get("/api/v1/tenant"));
  return (
    <>
      <PageHead title="Branding" sub="The logo, colours and links people see on the sign-in pages. Organizations can override them." />
      <ErrorText error={tenant.error} />
      {tenant.data ? (
        <Card>
          <BrandingEditor tenant value={tenant.data.tenant.branding} onSave={async (branding) => { await api.patch("/api/v1/tenant", { branding }); tenant.reload(); }} />
        </Card>
      ) : tenant.loading ? <Loading /> : null}
    </>
  );
}

function TenantName({ tenant, reload }: { tenant: any; reload: () => void }) {
  const [name, setName] = useState(tenant.name);
  const a = useAction();
  return (
    <Card title="Tenant">
      <div className="kv" style={{ marginBottom: 16 }}>
        <div>ID</div><div><Id id={tenant.id} /></div>
        <div>Slug</div><div><code>{tenant.slug}</code></div>
      </div>
      <form className="inline-form" onSubmit={async (e) => { e.preventDefault(); if (await a.run(() => api.patch("/api/v1/tenant", { name }))) reload(); }}>
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} required />
        </Field>
        <Button type="submit" kind="primary" busy={a.busy} disabled={name === tenant.name}>Rename</Button>
      </form>
      <ErrorText error={a.error} />
    </Card>
  );
}

function ApiAccess({ value, onSaved }: { value: any; onSaved: () => void }) {
  const [cors, setCors] = useState((value.cors_origins ?? []).join("\n"));
  const [retention, setRetention] = useState<number | null>(value.audit_retention_days ?? null);
  const [saved, setSaved] = useState(false);
  const a = useAction();
  return (
    <Card title="API access and retention">
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        if (await a.run(() => api.put("/api/v1/tenant/settings", { ...value, cors_origins: lines(cors), audit_retention_days: retention }))) { setSaved(true); onSaved(); }
      }}>
        <Field label="CORS origins" hint="Browser origins allowed to call the API with bearer tokens. One per line.">
          <textarea rows={3} value={cors} onChange={(e) => { setSaved(false); setCors(e.target.value); }} placeholder="https://app.example.com" />
        </Field>
        <div className="form-grid">
          <Field label="Audit retention (days)" hint="Empty: keep forever.">
            <input type="number" min={1} value={retention ?? ""} onChange={(e) => { setSaved(false); setRetention(e.target.value ? Number(e.target.value) : null); }} />
          </Field>
        </div>
        <ErrorText error={a.error} />
        {saved ? <Alert kind="success">Saved.</Alert> : null}
        <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save</Button></div>
      </form>
    </Card>
  );
}

const METHOD_LABELS: [string, string][] = [
  ["password", "Password"],
  ["passkey", "Passkeys"],
  ["email_otp", "Email one-time codes"],
  ["magic_link", "Sign-in links in code emails (magic links)"],
  ["sms_otp", "SMS one-time codes"],
  ["totp", "Authenticator apps (TOTP)"],
  ["recovery_codes", "Recovery codes"],
];

const DETAIL_EXAMPLE = `[
  {
    "type": "payment_initiation",
    "description": "Make a payment from your account",
    "actions": ["initiate"],
    "locations": ["https://pay.example.com"],
    "fields": ["instructedAmount", "creditorName"]
  }
]`;

/** Rich Authorization Requests (RFC 9396): the `authorization_details` types clients may request. */
function DetailTypes({ value, onSaved }: { value: any; onSaved: () => void }) {
  const [text, setText] = useState(JSON.stringify(value.authorization_details_types ?? [], null, 2));
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const a = useAction();
  return (
    <Card title="Authorization detail types">
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        let types: unknown;
        try {
          types = JSON.parse(text || "[]");
        } catch {
          setError("The types are not valid JSON.");
          return;
        }
        setError(null);
        const ok = await a.run(() => api.put("/api/v1/tenant/settings", { ...value, authorization_details_types: types }));
        if (ok) { setSaved(true); onSaved(); }
      }}>
        <p className="muted small" style={{ margin: 0 }}>
          Types clients may request in <code>authorization_details</code> (RFC 9396), if the app lists them. Users see each type's description when asked to consent.
          Empty <code>actions</code> or <code>locations</code> allow any; <code>fields</code> names the extra members a detail may hold.
        </p>
        <Field label="Types (JSON)">
          <textarea aria-label="Authorization detail types" rows={8} className="mono" value={text} placeholder={DETAIL_EXAMPLE} onChange={(e) => setText(e.target.value)} />
        </Field>
        <ErrorText error={error ?? a.error} />
        {saved ? <Alert kind="success">Saved.</Alert> : null}
        <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save types</Button></div>
      </form>
    </Card>
  );
}

function SettingsForm({ value, onSaved }: { value: any; onSaved: () => void }) {
  const [s, setS] = useState<any>(value);
  const a = useAction();
  const [saved, setSaved] = useState(false);
  const login = s.login ?? {};
  const set = (next: any) => { setSaved(false); setS(next); };
  const setLogin = (k: string, v: unknown) => set({ ...s, login: { ...login, [k]: v } });
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      // The general page edits the detail types, CORS origins and retention: keep what was saved there.
      const ok = await a.run(() => api.put("/api/v1/tenant/settings", {
        ...s, authorization_details_types: value.authorization_details_types, cors_origins: value.cors_origins, audit_retention_days: value.audit_retention_days,
      }));
      if (ok) { setSaved(true); onSaved(); }
    }}>
      <Card title="Sign-in methods">
        <div className="stack">
          <fieldset className="check-grid">
            <legend className="sr-only">Sign-in methods</legend>
            {METHOD_LABELS.map(([k, l]) => <Check key={k} label={l} checked={!!login[k]} onChange={(v) => setLogin(k, v)} />)}
          </fieldset>
          <div className="form-grid">
            <div className="wide">
              <Field label="Multi-factor authentication">
                <select value={login.mfa ?? "enrolled"} onChange={(e) => setLogin("mfa", e.target.value)}>
                  <option value="off">Off (organizations may still require it)</option>
                  <option value="enrolled">When enrolled: users with a second factor must use it</option>
                  <option value="required">Required for everyone (enroll at sign-in)</option>
                </select>
              </Field>
            </div>
            <Field label="Shared passkey domain" hint="Optional. One host (this tenant's or a verified domain) that passkeys bind to on all of your sign-in domains. Changing it makes existing passkeys unusable.">
              <input value={s.passkey_rp_id ?? ""} onChange={(e) => set({ ...s, passkey_rp_id: e.target.value.trim() || null })} placeholder="login.example.com" />
            </Field>
          </div>
          <Check label="Allow self-registration on the login page" checked={!!login.registration} onChange={(v) => setLogin("registration", v)} />
          <Check label="Require a CAPTCHA for password, code and registration (needs a CAPTCHA provider)" checked={!!login.captcha} onChange={(v) => setLogin("captcha", v)} />
        </div>
      </Card>
      <Card title="Passwords">
        <div className="stack">
          <div className="form-grid">
            <Field label="Minimum password length" hint="8 to 128 characters.">
              <input type="number" min={8} max={128} value={s.password_min_length ?? 8} onChange={(e) => set({ ...s, password_min_length: Number(e.target.value) })} />
            </Field>
          </div>
          <Check label="Refuse passwords found in known breaches (Have I Been Pwned, k-anonymity)" checked={!!s.password_check_breached} onChange={(v) => set({ ...s, password_check_breached: v })} />
        </div>
      </Card>
      <Card title="Sessions and tokens">
        <div className="form-grid">
          <Field label="Session lifetime (hours)" hint="5 minutes to 90 days.">
            <input type="number" min={0.1} max={2160} step="any" value={Math.round((s.session_ttl_secs / 3600) * 100) / 100} onChange={(e) => set({ ...s, session_ttl_secs: Math.round(Number(e.target.value) * 3600) })} />
          </Field>
          <Field label="Session idle timeout (minutes)" hint="Sign out after this long without use. Empty: off.">
            <input type="number" min={5} value={s.session_idle_timeout_secs ? Math.round(s.session_idle_timeout_secs / 60) : ""} onChange={(e) => set({ ...s, session_idle_timeout_secs: e.target.value ? Math.round(Number(e.target.value) * 60) : null })} />
          </Field>
          <Field label="Access token lifetime (minutes)" hint="1 minute to 24 hours.">
            <input type="number" min={1} max={1440} value={Math.round((s.access_token_ttl_secs ?? 900) / 60)} onChange={(e) => set({ ...s, access_token_ttl_secs: Math.round(Number(e.target.value) * 60) })} />
          </Field>
          <Field label="ID token lifetime (minutes)" hint="1 minute to 24 hours.">
            <input type="number" min={1} max={1440} value={Math.round((s.id_token_ttl_secs ?? 3600) / 60)} onChange={(e) => set({ ...s, id_token_ttl_secs: Math.round(Number(e.target.value) * 60) })} />
          </Field>
          <Field label="Refresh token lifetime (days)" hint="Up to 365 days; each refresh issues a new token.">
            <input type="number" min={0.01} max={365} step="any" value={Math.round(((s.refresh_token_ttl_secs ?? 2592000) / 86400) * 100) / 100} onChange={(e) => set({ ...s, refresh_token_ttl_secs: Math.round(Number(e.target.value) * 86400) })} />
          </Field>
        </div>
      </Card>
      <Card title="Sign-in risk">
        <div className="stack">
          <p className="muted small" style={{ margin: 0 }}>Each sign-in scores 40 for a device the user hasn't used, 30 for a network none of their devices used and 10 per recent failed attempt (up to 30). A user's first device scores nothing.</p>
          <div className="form-grid">
            <Field label="Action at the threshold">
              <select value={s.risk?.action ?? "allow"} onChange={(e) => set({ ...s, risk: { ...s.risk, action: e.target.value } })}>
                <option value="allow">Allow</option>
                <option value="mfa">Ask for a second factor</option>
                <option value="block">Block the sign-in</option>
              </select>
            </Field>
            <Field label="Threshold" hint="1 to 100.">
              <input type="number" min={1} max={100} value={s.risk?.threshold ?? 60} onChange={(e) => set({ ...s, risk: { ...s.risk, threshold: Number(e.target.value) } })} />
            </Field>
          </div>
          <Check label="Email users when they sign in from a new device" checked={!!s.risk?.notify_new_device} onChange={(v) => set({ ...s, risk: { ...s.risk, notify_new_device: v } })} />
        </div>
      </Card>
      <div className="save-bar">
        <ErrorText error={a.error} />
        {saved ? <Alert kind="success">Saved.</Alert> : null}
        <span className="spacer" />
        <Button type="submit" kind="primary" busy={a.busy}>Save settings</Button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------------------
// Providers

const PROVIDER_FIELDS: Record<string, Record<string, [string, string, string?][]>> = {
  email: {
    smtp: [["host", "SMTP host"], ["port", "Port", "number"], ["security", "Security (starttls, tls, none)"], ["username", "Username"], ["password", "Password", "password"], ["from", "From address"]],
    sendgrid: [["api_key", "API key", "password"], ["from", "From address"]],
    mailgun: [["api_key", "API key", "password"], ["domain", "Sending domain"], ["region", "Region (us, eu)"], ["from", "From address"]],
    postmark: [["server_token", "Server token", "password"], ["message_stream", "Message stream (default outbound)"], ["from", "From address"]],
    ses: [["region", "AWS region"], ["access_key_id", "Access key ID"], ["secret_access_key", "Secret access key", "password"], ["configuration_set", "Configuration set (optional)"], ["from", "From address"]],
    resend: [["api_key", "API key", "password"], ["from", "From address"]],
    brevo: [["api_key", "API key", "password"], ["from", "From address"]],
    sparkpost: [["api_key", "API key", "password"], ["region", "Region (us, eu)"], ["from", "From address"]],
    mailjet: [["api_key", "API key", "password"], ["secret_key", "Secret key", "password"], ["from", "From address"]],
    mandrill: [["api_key", "API key (Mailchimp Transactional)", "password"], ["from", "From address"]],
    http: [["endpoint", "Endpoint URL"], ["signing_key", "Signing key", "password"]],
    log: [],
  },
  sms: {
    twilio: [["account_sid", "Account SID"], ["auth_token", "Auth token", "password"], ["from", "From number or Messaging Service SID"]],
    http: [["endpoint", "Endpoint URL"], ["signing_key", "Signing key", "password"]],
    log: [],
  },
  captcha: {
    recaptcha_v2: [["site_key", "Site key"], ["secret", "Secret", "password"]],
    recaptcha_v3: [["site_key", "Site key"], ["secret", "Secret", "password"], ["min_score", "Minimum score (0-1)", "number"]],
    hcaptcha: [["site_key", "Site key"], ["secret", "Secret", "password"]],
    turnstile: [["site_key", "Site key"], ["secret", "Secret", "password"]],
  },
};

function ProviderCard({ kind, data, reload }: { kind: string; data: any; reload: () => void }) {
  const current = data?.config ?? null;
  const kinds = Object.keys(PROVIDER_FIELDS[kind]);
  const [provider, setProvider] = useState<string>(current?.provider ?? kinds[0]);
  const [f, setF] = useState<Record<string, string>>(() => {
    const o: Record<string, string> = {};
    for (const [k, v] of Object.entries(current ?? {})) if (k !== "provider" && v !== null && typeof v !== "object") o[k] = String(v);
    return o;
  });
  const [to, setTo] = useState("");
  const a = useAction();
  const [msg, setMsg] = useState<string | null>(null);
  const fields = PROVIDER_FIELDS[kind][provider] ?? [];
  const title = { email: "Email", sms: "SMS", captcha: "CAPTCHA" }[kind];
  return (
    <Card title={<>{title} {current ? <Badge tone="good">{current.provider}</Badge> : data?.deployment_default ? <Badge>deployment default</Badge> : <Badge tone="warn">not configured</Badge>}</>}>
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setMsg(null);
        const body: Record<string, unknown> = { provider };
        for (const [k, , t] of fields) {
          const v = f[k];
          if (v === undefined || v === "") continue;
          body[k] = t === "number" ? Number(v) : v;
        }
        if (await a.run(() => api.put(`/api/v1/tenant/providers/${kind}`, body))) { setMsg("Saved."); reload(); }
      }}>
        <Field label="Provider">
          <select value={provider} onChange={(e) => setProvider(e.target.value)}>{kinds.map((k) => <option key={k} value={k}>{k}</option>)}</select>
        </Field>
        {provider === "log" ? <Alert kind="warning">Messages are written to the server log instead of being sent. Development only.</Alert> : null}
        <div className="grid2">
          {fields.map(([k, l, t]) => (
            <Field key={k} label={l} hint={f[k] === "***" ? "Stored. Keep *** to leave it unchanged." : undefined}>
              <input type={t === "password" ? "password" : t === "number" ? "number" : "text"} step="any" autoComplete="off" value={f[k] ?? ""} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
            </Field>
          ))}
        </div>
        <ErrorText error={a.error} />
        {msg ? <Alert kind="success">{msg}</Alert> : null}
        <div className="row">
          {current ? <Confirm label="Remove" question={`Remove the ${title} provider?${data?.deployment_default ? " The deployment default will be used." : ""}`} onConfirm={async () => { await api.del(`/api/v1/tenant/providers/${kind}`); reload(); }} /> : null}
          <div className="spacer" />
          {kind !== "captcha" && (current || data?.deployment_default) ? (
            <>
              <input style={{ maxWidth: 220 }} placeholder={kind === "email" ? "test@example.com" : "+15551234567"} value={to} onChange={(e) => setTo(e.target.value)} />
              <Button busy={a.busy} disabled={!to} onClick={async () => { setMsg(null); if ((await a.run(() => api.post(`/api/v1/tenant/providers/${kind}/test`, { to }))) !== undefined) setMsg("Test message sent."); }}>Send test</Button>
            </>
          ) : null}
          <Button type="submit" kind="primary" busy={a.busy}>Save</Button>
        </div>
      </form>
    </Card>
  );
}

export function Providers() {
  const p = useLoad(() => api.get("/api/v1/tenant/providers"));
  return (
    <>
      <PageHead title="Email, SMS & CAPTCHA" sub="Delivery of one-time codes and verification messages, and bot protection. Secrets are encrypted at rest." />
      <ErrorText error={p.error} />
      {p.data ? ["email", "sms", "captcha"].map((k) => <ProviderCard key={k + JSON.stringify(p.data[k])} kind={k} data={p.data[k]} reload={p.reload} />) : <Loading />}
    </>
  );
}

// ---------------------------------------------------------------------------
// Domains

export function DomainsPanel({ orgId }: { orgId?: string }) {
  const d = useLoad(() => api.get("/api/v1/domains" + qs({ org_id: orgId })).then((x) => items<any>(x, "domains")), [orgId]);
  const [host, setHost] = useState("");
  const [org, setOrg] = useState(orgId ?? "");
  const a = useAction();
  return (
    <>
      <ErrorText error={d.error ?? a.error} />
      <Card flush title="Custom domains" actions={
        <FormModal label="Add domain" title="Add custom domain" submit={async () => { await api.post("/api/v1/domains", { hostname: host, org_id: org || undefined }); setHost(""); d.reload(); }}>
          {() => (
            <>
              <Field label="Hostname" hint="e.g. login.example.com. Point it at this server (CNAME), then verify ownership with a DNS TXT record."><input autoFocus required value={host} onChange={(e) => setHost(e.target.value)} /></Field>
              {!orgId ? <Field label="Organization" hint="Requests on this domain use the organization's branding and policy."><OrgSelect value={org} onChange={setOrg} allowNone /></Field> : null}
            </>
          )}
        </FormModal>
      }>
        <Table rows={d.data} rowKey={(x) => x.id} empty="No custom domains." cols={[
          { h: "Hostname", c: (x) => <code>{x.hostname}</code> },
          { h: "Status", c: (x) => <Badge tone={x.status === "verified" ? "good" : x.status === "failed" ? "bad" : "warn"}>{x.status}</Badge> },
          { h: "Verification (TXT)", c: (x) => (x.status === "verified" ? <span className="muted">—</span> : (
            <div className="small stack" style={{ gap: 2 }}>
              <div className="row"><code>{x.verification?.name}</code><Copy text={x.verification?.name ?? ""} label="Name" /></div>
              <div className="row"><code>{x.verification?.value}</code><Copy text={x.verification?.value ?? ""} label="Value" /></div>
            </div>
          )) },
          { h: "", cls: "right", c: (x) => (
            <div className="row end">
              {x.status !== "verified" ? <Button small busy={a.busy} onClick={async () => { await a.run(() => api.post(`/api/v1/domains/${enc(x.id)}/verify`)); d.reload(); }}>Verify</Button> : null}
              <Confirm label="Remove" question={`Remove ${x.hostname}?`} onConfirm={async () => { await api.del(`/api/v1/domains/${enc(x.id)}`); d.reload(); }} />
            </div>
          ) },
        ]} />
      </Card>
    </>
  );
}

export function Domains() {
  return (
    <>
      <PageHead title="Custom domains" sub="Serve the login, OIDC endpoints and console on your own hostnames." />
      <DomainsPanel />
    </>
  );
}

// ---------------------------------------------------------------------------
// Keys

export function Keys() {
  const k = useLoad(() => api.get("/api/v1/keys").then((d) => items<any>(d, "keys")));
  const [alg, setAlg] = useState("RS256");
  return (
    <>
      <PageHead title="Signing keys" sub="Keys that sign ID and access tokens. Retired keys stay in the JWKS until their tokens expire." actions={
        <div className="row">
          <select value={alg} onChange={(e) => setAlg(e.target.value)} style={{ width: "auto" }}><option>RS256</option><option>ES256</option><option>EdDSA</option></select>
          <Confirm kind="primary" small={false} label="Rotate" question={`Create a new ${alg} key and make it active? The current key keeps validating existing tokens during the grace period.`} onConfirm={async () => { await api.post("/api/v1/keys/rotate", { alg }); k.reload(); }} />
        </div>
      } />
      <ErrorText error={k.error} />
      <Card flush>
        <Table rows={k.data} rowKey={(x) => x.id} cols={[
          { h: "Key ID", c: (x) => <code>{x.kid}</code> },
          { h: "Algorithm", c: (x) => x.alg },
          { h: "Status", c: (x) => <Badge tone={x.status === "active" ? "good" : x.status === "retired" ? "warn" : undefined}>{x.status}</Badge> },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
          { h: "Removed after", c: (x) => <Time at={x.retire_after} /> },
        ]} />
      </Card>
    </>
  );
}

// ---------------------------------------------------------------------------
// Actions

export function Actions() {
  const targets = useLoad(() => api.get("/api/v1/actions/targets").then((d) => items<any>(d, "targets")));
  const execs = useLoad(() => api.get("/api/v1/actions/executions").then((d) => items<any>(d, "executions")));
  const catalog = useLoad(() => api.get("/api/v1/actions/events"));
  const [secret, setSecret] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<any | null>(null);
  const [t, setT] = useState({ name: "", target_type: "webhook", endpoint: "", timeout_ms: "5000", interrupt_on_error: false });
  const [ex, setEx] = useState<{ condition: string; target_ids: string[] }>({ condition: "", target_ids: [] });
  const targetName = (id: string) => targets.data?.find((x) => x.id === id)?.name ?? id;
  return (
    <>
      <PageHead title="Actions & webhooks" sub="Send signed events to your endpoints, or call them synchronously to customize tokens and flows." />
      <ErrorText error={targets.error ?? execs.error} />
      {secret ? (
        <Modal title="Target signing key" onClose={() => setSecret(null)}>
          <div className="stack">
            <SecretOnce label="signing key" value={secret} />
            <p className="muted small">Verify the <code>oauthz-signature</code> header (<code>t=&lt;unix&gt;,v1=&lt;hex HMAC-SHA256 of "t.body"&gt;</code>) with this key. See <code>examples/webhook-receiver</code>.</p>
            <div className="row end"><Button kind="primary" onClick={() => setSecret(null)}>Done</Button></div>
          </div>
        </Modal>
      ) : null}
      <Card flush title="Targets" actions={
        <FormModal label="New target" title="New target" submit={async () => {
          const r = await api.post("/api/v1/actions/targets", { ...t, timeout_ms: Number(t.timeout_ms) || undefined });
          setSecret(r.signing_key);
          targets.reload();
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={t.name} onChange={(e) => setT({ ...t, name: e.target.value })} /></Field>
              <Field label="Endpoint"><input type="url" required value={t.endpoint} onChange={(e) => setT({ ...t, endpoint: e.target.value })} placeholder="https://hooks.example.com/oauthz" /></Field>
              <div className="grid2">
                <Field label="Type">
                  <select value={t.target_type} onChange={(e) => setT({ ...t, target_type: e.target.value })}>
                    <option value="webhook">webhook: queued, retried until 2xx</option>
                    <option value="call">call: synchronous, uses the response</option>
                    <option value="async">async: fire and forget</option>
                  </select>
                </Field>
                <Field label="Timeout (ms)"><input type="number" min={100} max={30000} value={t.timeout_ms} onChange={(e) => setT({ ...t, timeout_ms: e.target.value })} /></Field>
              </div>
              <Check label="Interrupt the flow if the call fails" checked={t.interrupt_on_error} onChange={(v) => setT({ ...t, interrupt_on_error: v })} />
            </>
          )}
        </FormModal>
      }>
        <Table rows={targets.data} rowKey={(x) => x.id} empty="No targets." cols={[
          { h: "Name", c: (x) => x.name },
          { h: "Type", c: (x) => <Badge>{x.target_type}</Badge> },
          { h: "Endpoint", c: (x) => <code className="small">{x.endpoint}</code> },
          { h: "Timeout", c: (x) => `${x.timeout_ms} ms` },
          { h: "", cls: "right", c: (x) => (
            <div className="row end">
              <Button small onClick={async () => setDeliveries({ target: x, list: items(await api.get(`/api/v1/actions/targets/${enc(x.id)}/deliveries`), "deliveries") })}>Deliveries</Button>
              <Confirm label="Delete" question={`Delete ${x.name}? Executions using it stop calling it.`} onConfirm={async () => { await api.del(`/api/v1/actions/targets/${enc(x.id)}`); targets.reload(); execs.reload(); }} />
            </div>
          ) },
        ]} />
      </Card>
      <Card flush title="Executions" actions={
        <FormModal label="Set execution" title="Set execution" submit={async () => { await api.put("/api/v1/actions/executions", ex); setEx({ condition: "", target_ids: [] }); execs.reload(); }}>
          {() => (
            <>
              <Field label="Condition" hint={<>e.g. <code>event:user.*</code>, <code>event:org.created</code>, <code>function:pre_access_token</code>, <code>request:*</code></>}>
                <input required list="conditions" value={ex.condition} onChange={(e) => setEx({ ...ex, condition: e.target.value })} />
                <datalist id="conditions">
                  {/* Options are suggestions for the labelled input above. */}
                  {/* oxlint-disable-next-line jsx-a11y/control-has-associated-label */}
                  {["event:*", ...(catalog.data?.events ?? []).map((e: any) => `event:${e.type}`), ...(catalog.data?.functions ?? []).map((f: any) => `function:${typeof f === "string" ? f : f.name}`)].map((c: string) => <option key={c} value={c} />)}
                </datalist>
              </Field>
              <Field label="Targets (in order)" hint="Select none to remove the execution.">
                <div className="stack" style={{ gap: 4 }}>
                  {(targets.data ?? []).map((x) => (
                    <Check key={x.id} label={`${x.name} (${x.target_type})`} checked={ex.target_ids.includes(x.id)} onChange={(v) => setEx({ ...ex, target_ids: v ? [...ex.target_ids, x.id] : ex.target_ids.filter((y) => y !== x.id) })} />
                  ))}
                </div>
              </Field>
            </>
          )}
        </FormModal>
      }>
        <Table rows={execs.data} rowKey={(x) => x.condition} empty="No executions. An execution routes a condition (event, function or API request) to targets." cols={[
          { h: "Condition", c: (x) => <code>{x.condition}</code> },
          { h: "Targets", c: (x) => <div className="chips">{x.target_ids.map((id: string, i: number) => <Badge key={id}>{i + 1}. {targetName(id)}</Badge>)}</div> },
          { h: "", cls: "right", c: (x) => (
            <div className="row end">
              <Button small onClick={() => setEx({ condition: x.condition, target_ids: x.target_ids })}>Edit…</Button>
              <Confirm label="Remove" question="Remove this execution?" onConfirm={async () => { await api.put("/api/v1/actions/executions", { condition: x.condition, target_ids: [] }); execs.reload(); }} />
            </div>
          ) },
        ]} />
      </Card>
      {catalog.data ? (
        <Card title="Event catalog">
          <details>
            <summary>{(catalog.data.events ?? []).length} event types</summary>
            <Table rows={catalog.data.events} rowKey={(e: any) => e.type} cols={[{ h: "Type", c: (e: any) => <code>{e.type}</code> }, { h: "Description", c: (e: any) => e.description }]} />
          </details>
        </Card>
      ) : null}
      {deliveries ? (
        <Modal title={`Deliveries to ${deliveries.target.name}`} onClose={() => setDeliveries(null)} wide>
          <Table rows={deliveries.list} rowKey={(d: any) => String(d.id)} empty="No deliveries yet." cols={[
            { h: "Event", c: (d: any) => <Id id={d.event_id} /> },
            { h: "Status", c: (d: any) => <Badge tone={d.status === "delivered" ? "good" : d.status === "failed" ? "bad" : "warn"}>{d.status}</Badge> },
            { h: "Attempts", c: (d: any) => d.attempts },
            { h: "Last response", c: (d: any) => <span className="small">{d.last_status ?? ""} {d.last_error ?? ""}</span> },
            { h: "Created", c: (d: any) => <Time at={d.created_at} /> },
          ]} />
        </Modal>
      ) : null}
    </>
  );
}

// ---------------------------------------------------------------------------
// ReBAC playground

export function AuthzPlayground() {
  const [c, setC] = useState({ object: "", relation: "can_view", subject: "" });
  const [result, setResult] = useState<boolean | null>(null);
  const [w, setW] = useState({ object: "", relation: "viewer", subject: "", op: "write" });
  const [done, setDone] = useState<string | null>(null);
  const ca = useAction();
  const wa = useAction();
  return (
    <>
      <PageHead title="Permissions (ReBAC)" sub="Relationship tuples: object#relation@subject. Built-in types: tenant, org, project, app, team, user, sa." />
      <Card title="Check a permission">
        <form className="stack" onSubmit={async (e) => {
          e.preventDefault();
          setResult(null);
          const r = await ca.run(() => api.post<{ allowed: boolean }>("/api/v1/authz/check", { object: c.object, relation: c.relation, subject: c.subject || undefined }));
          if (r) setResult(r.allowed);
        }}>
          <div className="grid2">
            <Field label="Object" hint="type:id, e.g. project:zid:…"><input required value={c.object} onChange={(e) => setC({ ...c, object: e.target.value })} /></Field>
            <Field label="Relation / permission"><input required value={c.relation} onChange={(e) => setC({ ...c, relation: e.target.value })} /></Field>
            <Field label="Subject" hint="Empty: you. e.g. user:zid:… or sa:zid:…"><input value={c.subject} onChange={(e) => setC({ ...c, subject: e.target.value })} /></Field>
          </div>
          <ErrorText error={ca.error} />
          {result !== null ? <Alert kind={result ? "success" : "error"}>{result ? "Allowed" : "Denied"}</Alert> : null}
          <div className="row end"><Button type="submit" kind="primary" busy={ca.busy}>Check</Button></div>
        </form>
      </Card>
      <Card title="Write a relationship">
        <form className="stack" onSubmit={async (e) => {
          e.preventDefault();
          setDone(null);
          const tuple = `${w.object.trim()}#${w.relation.trim()}@${w.subject.trim()}`;
          const r = await wa.run(() => api.post("/api/v1/authz/tuples", w.op === "write" ? { writes: [tuple] } : { deletes: [tuple] }));
          if (r !== undefined) setDone(w.op === "write" ? "Written." : "Deleted.");
        }}>
          <div className="grid2">
            <Field label="Object"><input required value={w.object} onChange={(e) => setW({ ...w, object: e.target.value })} placeholder="project:zid:…" /></Field>
            <Field label="Relation"><input required value={w.relation} onChange={(e) => setW({ ...w, relation: e.target.value })} /></Field>
            <Field label="Subject" hint="user:zid:…, sa:zid:… or a userset like team:zid:…#member"><input required value={w.subject} onChange={(e) => setW({ ...w, subject: e.target.value })} /></Field>
            <Field label="Operation"><select value={w.op} onChange={(e) => setW({ ...w, op: e.target.value })}><option value="write">Write</option><option value="delete">Delete</option></select></Field>
          </div>
          <ErrorText error={wa.error} />
          {done ? <Alert kind="success">{done}</Alert> : null}
          <div className="row end"><Button type="submit" kind="primary" busy={wa.busy}>Apply</Button></div>
        </form>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------------------
// System (super admin)

export function SystemTenants() {
  const { me } = useMe();
  const sa = me.permissions.super_admin;
  const support = !!me.permissions.platform_impersonate;
  const t = useLoad(() => (sa || support ? api.list<any>("/api/v1/system/tenants", "tenants") : Promise.resolve([])), [sa, support]);
  const [f, setF] = useState({ name: "", slug: "", create_admin: true });
  const [created, setCreated] = useState<any | null>(null);
  const [edit, setEdit] = useState<any | null>(null);
  const [name, setName] = useState("");
  useEffect(() => setName(edit?.name ?? ""), [edit]);
  if (!sa && !support) return <Alert>Only super administrators can manage tenants.</Alert>;
  return (
    <>
      <PageHead title="Tenants" sub="Each tenant is an isolated directory with its own issuer, users and keys." actions={!sa ? undefined :
        <FormModal label="New tenant" title="New tenant" submit={async () => {
          const r = await api.post("/api/v1/system/tenants", f);
          setCreated(r);
          setF({ name: "", slug: "", create_admin: true });
          t.reload();
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
              <Field label="Slug" hint="Becomes the tenant's subdomain."><input required pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} /></Field>
              <Check label="Create an admin service account and return its token" checked={f.create_admin} onChange={(v) => setF({ ...f, create_admin: v })} />
            </>
          )}
        </FormModal>
      } />
      <ErrorText error={t.error} />
      {created ? (
        <Modal title={`Tenant ${created.tenant?.name} created`} onClose={() => setCreated(null)}>
          <div className="stack">
            <div className="kv"><div>URL</div><div><a href={created.tenant?.url}>{created.tenant?.url}</a></div></div>
            {created.admin?.token ? <SecretOnce label="admin token" value={created.admin.token} /> : null}
            <div className="row end"><Button kind="primary" onClick={() => setCreated(null)}>Done</Button></div>
          </div>
        </Modal>
      ) : null}
      {edit ? (
        <Modal title={`Edit ${edit.name}`} onClose={() => setEdit(null)} wide>
          <div className="stack">
            <form className="row" onSubmit={async (e) => { e.preventDefault(); await api.patch(`/api/v1/system/tenants/${enc(edit.id)}`, { name: nul(name) ?? edit.name }); t.reload(); setEdit(null); }}>
              <input style={{ maxWidth: 360 }} value={name} onChange={(e) => setName(e.target.value)} />
              <Button type="submit" kind="primary">Rename</Button>
            </form>
            <BrandingEditor tenant value={edit.branding} onSave={async (branding) => { await api.patch(`/api/v1/system/tenants/${enc(edit.id)}`, { branding }); t.reload(); }} />
          </div>
        </Modal>
      ) : null}
      <Card flush>
        <Table rows={t.data} rowKey={(x) => x.id} cols={[
          { h: "Name", c: (x) => <span>{x.name} {x.is_default ? <Badge tone="accent">default</Badge> : null}</span> },
          { h: "Slug", c: (x) => <code>{x.slug}</code> },
          { h: "URL", c: (x) => <a href={x.url} target="_blank" rel="noreferrer"><code className="small">{x.url}</code></a> },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
          { h: "", cls: "right", c: (x) => (
            <div className="row end">
              {support ? <PlatformImpersonateButton tenantId={x.id} tenantName={x.name} /> : null}
              {sa ? <Button small onClick={() => setEdit(x)}>Edit</Button> : null}
              {x.is_default || !sa ? null : <Confirm label="Delete" confirmText={x.slug} question={<>Delete tenant <strong>{x.name}</strong> and <em>all</em> of its data? This cannot be undone.</>} onConfirm={async () => { await api.del(`/api/v1/system/tenants/${enc(x.id)}` + qs({ confirm: x.slug })); t.reload(); }} />}
            </div>
          ) },
        ]} />
      </Card>
      {sa ? <PlatformImpersonators /> : null}
    </>
  );
}
