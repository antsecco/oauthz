import { Fragment, useCallback, useEffect, useState } from "react";
import { request } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "../components/Brand";
import { Alert, Badge, Button, Card, Check, Confirm, Copy, ErrorText, Field, Loading, SecretOnce, Table, Time, errMsg, lines, useAction } from "../components/ui";

// The self-service setup page: a customer's IT admin opens a setup link
// (`/ui/setup#<token>`) and configures their organization's single sign-on
// and SCIM provisioning without an account. The token stays in the URL's
// fragment, which the browser never sends to a server.

type Overview = {
  org: { id: string; name: string };
  name: string;
  expires_at: string;
  sso: boolean;
  scim: boolean;
  idp_kinds?: string[];
  service_provider?: { saml_entity_id: string; saml_acs_url: string; saml_metadata_url: string; oidc_redirect_uri: string };
  idp?: any;
  scim_base_url?: string;
  scim_tokens?: { id: string; name: string; last_used_at: string | null; revoked_at: string | null; created_at: string }[];
};

const KIND_LABELS: Record<string, string> = {
  saml: "SAML 2.0",
  oidc: "OpenID Connect",
  microsoft: "Microsoft Entra ID",
  google: "Google Workspace",
  okta: "Okta",
  onelogin: "OneLogin",
  auth0: "Auth0",
};
const DOMAIN_KINDS: Record<string, string> = { okta: "example.okta.com", onelogin: "example.onelogin.com", auth0: "example.us.auth0.com" };

function useSetup(token: string) {
  return useCallback(
    <T = any,>(method: string, path: string, body?: unknown) => request<T>(method, path, body, { redirectOn401: false, headers: { Authorization: `Bearer ${token}` } }),
    [token],
  );
}

function Kv({ rows }: { rows: [string, string][] }) {
  return (
    <div className="kv small">
      {rows.map(([k, v]) => (
        <Fragment key={k}>
          <div>{k}</div>
          <div className="row"><code style={{ wordBreak: "break-all" }}>{v}</code><Copy text={v} /></div>
        </Fragment>
      ))}
    </div>
  );
}

function SsoCard({ o, call, reload }: { o: Overview; call: ReturnType<typeof useSetup>; reload: () => void }) {
  const idp = o.idp;
  const c = idp?.config ?? {};
  const [f, setF] = useState({
    kind: idp?.kind ?? "saml",
    name: idp?.name ?? `${o.org.name} SSO`,
    client_id: c.client_id ?? "",
    client_secret: "",
    issuer: c.issuer ?? "",
    domain: c.domain ?? "",
    microsoft_tenant: c.microsoft_tenant ?? "",
    saml_metadata: "",
    saml_entity_id: c.saml_entity_id ?? "",
    saml_sso_url: c.saml_sso_url ?? "",
    saml_certificates: (c.saml_certificates ?? []).join("\n\n"),
    trust_email: c.trust_email ?? false,
    jit_users: c.jit_users ?? true,
    email_domains: (idp?.email_domains ?? []).join("\n"),
    enabled: idp?.enabled ?? true,
  });
  const [saved, setSaved] = useState(false);
  const a = useAction();
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setF({ ...f, [k]: e.target.value });
  const saml = f.kind === "saml";
  const sp = o.service_provider!;
  const opt = (v: string) => v.trim() || null;
  return (
    <Card title="Single sign-on" actions={idp ? <Badge tone={idp.enabled ? "good" : "warn"}>{idp.enabled ? "configured" : "disabled"}</Badge> : <Badge>not configured</Badge>}>
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        const config = {
          ...c,
          client_id: f.client_id,
          issuer: opt(f.issuer),
          domain: opt(f.domain),
          microsoft_tenant: opt(f.microsoft_tenant),
          ...(saml
            ? f.saml_metadata.trim()
              ? { saml_metadata: f.saml_metadata }
              : { saml_entity_id: opt(f.saml_entity_id), saml_sso_url: opt(f.saml_sso_url), saml_certificates: f.saml_certificates.split(/\n\s*\n/).map((x: string) => x.trim()).filter(Boolean) }
            : {}),
          trust_email: f.trust_email,
          jit_users: f.jit_users,
        };
        const body: any = { kind: f.kind, name: f.name, config, email_domains: lines(f.email_domains), enabled: f.enabled };
        if (f.client_secret) body.client_secret = f.client_secret;
        if (await a.run(() => call("PUT", "/setup/idp", body))) {
          setSaved(true);
          reload();
        }
      }}>
        <Field label="Identity provider">
          <select value={f.kind} onChange={set("kind")}>{(o.idp_kinds ?? []).map((k) => <option key={k} value={k}>{KIND_LABELS[k] ?? k}</option>)}</select>
        </Field>
        <div className="stack">
          <strong>Enter these values at your identity provider</strong>
          {saml ? (
            <Kv rows={[["Entity ID (audience)", sp.saml_entity_id], ["ACS URL (reply URL)", sp.saml_acs_url], ["SP metadata URL", sp.saml_metadata_url]]} />
          ) : (
            <Kv rows={[["Redirect URI", sp.oidc_redirect_uri]]} />
          )}
          {saml && !idp ? <p className="small muted" style={{ margin: 0 }}>The metadata URL starts working once you save the provider.</p> : null}
        </div>
        <Field label="Name"><input required maxLength={200} value={f.name} onChange={set("name")} /></Field>
        {saml ? (
          <>
            <Field label="IdP metadata XML" hint="Paste your identity provider's SAML metadata, or fill in the fields below."><textarea rows={4} value={f.saml_metadata} onChange={set("saml_metadata")} /></Field>
            {!f.saml_metadata.trim() ? (
              <>
                <div className="grid2">
                  <Field label="IdP entity ID"><input value={f.saml_entity_id} onChange={set("saml_entity_id")} /></Field>
                  <Field label="SSO URL (HTTP-Redirect)"><input type="url" value={f.saml_sso_url} onChange={set("saml_sso_url")} /></Field>
                </div>
                <Field label="Signing certificate" hint="PEM. Separate several with a blank line."><textarea rows={4} value={f.saml_certificates} onChange={set("saml_certificates")} /></Field>
              </>
            ) : null}
          </>
        ) : (
          <div className="grid2">
            <Field label="Client ID"><input required value={f.client_id} onChange={set("client_id")} /></Field>
            <Field label="Client secret" hint={idp?.has_client_secret ? "Leave empty to keep the current secret." : undefined}><input type="password" autoComplete="off" value={f.client_secret} onChange={set("client_secret")} /></Field>
          </div>
        )}
        {f.kind === "oidc" ? <Field label="Issuer URL" hint="Endpoints are discovered from the issuer."><input type="url" required value={f.issuer} onChange={set("issuer")} /></Field> : null}
        {f.kind in DOMAIN_KINDS ? <Field label="Domain" hint="Your tenant's host name."><input required value={f.domain} onChange={set("domain")} placeholder={DOMAIN_KINDS[f.kind]} /></Field> : null}
        {f.kind === "microsoft" ? <Field label="Directory (tenant) ID"><input value={f.microsoft_tenant} onChange={set("microsoft_tenant")} /></Field> : null}
        <Field label="Email domains" hint="People with these email domains are sent to this provider. One per line."><textarea rows={2} value={f.email_domains} onChange={set("email_domains")} placeholder="example.com" /></Field>
        {saml ? <Check label="The identity provider only asserts verified email addresses" checked={f.trust_email} onChange={(v) => setF({ ...f, trust_email: v })} /> : null}
        <Check label="Create accounts on first sign-in" checked={f.jit_users} onChange={(v) => setF({ ...f, jit_users: v })} />
        <Check label="Enabled" checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} />
        <ErrorText error={a.error} />
        {saved ? <Alert kind="success">Saved.</Alert> : null}
        <div className="row end">
          {idp ? <Confirm label="Remove" question="Remove this identity provider? People can no longer sign in through it." onConfirm={async () => { await call("DELETE", "/setup/idp"); reload(); }} /> : null}
          <Button type="submit" kind="primary" busy={a.busy}>{idp ? "Save" : "Create"}</Button>
        </div>
      </form>
    </Card>
  );
}

function ScimCard({ o, call, reload }: { o: Overview; call: ReturnType<typeof useSetup>; reload: () => void }) {
  const [name, setName] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const a = useAction();
  const base = o.scim_base_url!;
  return (
    <Card title="SCIM provisioning">
      <div className="stack">
        <p className="muted" style={{ margin: 0 }}>Connect your directory (Okta, Entra ID, OneLogin, JumpCloud…) to create, update and deactivate this organization's users and groups.</p>
        <Kv rows={[["SCIM base URL", base]]} />
        {secret ? <SecretOnce label="SCIM token" value={secret} /> : null}
        <form className="row" onSubmit={async (e) => {
          e.preventDefault();
          const r = await a.run(() => call<{ token: string }>("POST", "/setup/scim-tokens", { name }));
          if (r) {
            setSecret(r.token);
            setName("");
            reload();
          }
        }}>
          <input required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} placeholder="Token name, e.g. Okta" aria-label="Token name" style={{ flex: 1 }} />
          <Button type="submit" kind="primary" busy={a.busy}>Create token</Button>
        </form>
        <ErrorText error={a.error} />
        <Table rows={o.scim_tokens} rowKey={(x) => x.id} empty="No SCIM tokens yet." cols={[
          { h: "Name", c: (x) => x.name },
          { h: "Status", c: (x) => (x.revoked_at ? <Badge tone="bad">revoked</Badge> : <Badge tone="good">active</Badge>) },
          { h: "Last used", c: (x) => <Time at={x.last_used_at} /> },
          { h: "", cls: "right", c: (x) => (x.revoked_at ? null : <Confirm label="Revoke" question="Revoke this token? Provisioning through it stops." onConfirm={async () => { await call("DELETE", `/setup/scim-tokens/${encodeURIComponent(x.id)}`); reload(); }} />) },
        ]} />
      </div>
    </Card>
  );
}

export default function Setup() {
  const token = decodeURIComponent(window.location.hash.replace(/^#/, ""));
  const call = useSetup(token);
  const b = branding();
  const [o, setO] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    call<Overview>("GET", "/setup").then(setO).catch((e) => setError(errMsg(e)));
  }, [call]);
  useEffect(() => {
    if (token) reload();
  }, [token, reload]);
  return (
    <div className="auth-wrap">
      <main className="stack" style={{ width: "min(760px, 100%)" }}>
        <div className="brand">
          <Logo b={b} size={48} alt={b.display_name ?? ""} />
          <h1>{o ? `Set up ${o.org.name}` : "Organization setup"}</h1>
          {o ? <div className="muted">This link expires <Time at={o.expires_at} />.</div> : null}
        </div>
        {!token ? (
          <Alert>This setup link is incomplete. Open the full link you were sent.</Alert>
        ) : error ? (
          <Alert>{error}</Alert>
        ) : !o ? (
          <Loading />
        ) : (
          <>
            {o.sso ? <SsoCard key={o.idp?.id ?? "new"} o={o} call={call} reload={reload} /> : null}
            {o.scim ? <ScimCard o={o} call={call} reload={reload} /> : null}
          </>
        )}
      </main>
    </div>
  );
}
