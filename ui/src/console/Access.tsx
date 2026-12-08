import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { api, enc, qs } from "../lib/api";
import { items } from "../lib/me";
import { CreateTokenButton, TokenTable } from "../account/Account";
import { Alert, Badge, Button, Card, Check, Confirm, Copy, ErrorText, Field, Id, Loading, Modal, PageHead, SecretOnce, Table, Time, lines, useAction, useLoad } from "../components/ui";
import { FormModal, nul, PrincipalPicker, slugify } from "./forms";
import { OrgSelect, useOrgs } from "./Orgs";

function OrgName({ id }: { id: string | null | undefined }) {
  const orgs = useOrgs();
  if (!id) return <span className="muted">tenant</span>;
  return <Link to={`/console/orgs/${enc(id)}`}>{orgs.data?.find((o) => o.id === id)?.name ?? id}</Link>;
}

function SecretModal({ label, value, extra, onClose }: { label: string; value: string | null; extra?: React.ReactNode; onClose: () => void }) {
  if (!value) return null;
  return (
    <Modal title={`New ${label}`} onClose={onClose}>
      <div className="stack">
        <SecretOnce label={label} value={value} />
        {extra}
        <div className="row end"><Button kind="primary" onClick={onClose}>Done</Button></div>
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Teams

export function TeamsPanel({ orgId }: { orgId: string }) {
  const nav = useNavigate();
  const t = useLoad(() => api.list<any>("/api/v1/teams" + qs({ org_id: orgId }), "teams"), [orgId]);
  const [f, setF] = useState({ name: "", slug: "", description: "", touched: false });
  return (
    <>
      <ErrorText error={t.error} />
      <Card flush title="Teams" actions={
        <FormModal label="New team" title="New team" submit={async () => {
          const r = await api.post("/api/v1/teams", { org_id: orgId, name: f.name, slug: f.slug, description: nul(f.description) });
          nav(`/console/teams/${enc(r.id)}`);
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value, slug: f.touched ? f.slug : slugify(e.target.value) })} /></Field>
              <Field label="Slug"><input required value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value, touched: true })} /></Field>
              <Field label="Description"><input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
            </>
          )}
        </FormModal>
      }>
        <Table rows={t.data} rowKey={(x) => x.id} empty="No teams. Teams group members so you can grant permissions to all of them at once (team:<id>#member)." cols={[
          { h: "Name", c: (x) => <Link to={`/console/teams/${enc(x.id)}`}>{x.name}</Link> },
          { h: "Slug", c: (x) => <code>{x.slug}</code> },
          { h: "Description", c: (x) => <span className="muted">{x.description ?? ""}</span> },
          { h: "Source", c: (x) => (x.external_id ? <Badge>SCIM</Badge> : null) },
        ]} />
      </Card>
    </>
  );
}

export function TeamDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const t = useLoad(() => api.get(`/api/v1/teams/${enc(id)}`), [id]);
  const m = useLoad(() => api.get(`/api/v1/teams/${enc(id)}/members`).then((d) => items<any>(d, "members")), [id]);
  const [pid, setPid] = useState("");
  const [role, setRole] = useState("member");
  const [f, setF] = useState<{ name: string; description: string } | null>(null);
  const a = useAction();
  if (t.error) return <ErrorText error={t.error} />;
  if (!t.data) return <Loading />;
  const team = t.data;
  return (
    <>
      <PageHead crumbs={<><OrgName id={team.org_id} /> / teams</>} title={team.name} sub={<span className="row"><code>{team.slug}</code><Id id={team.id} /></span>} />
      <Card flush title="Members" actions={
        <FormModal label="Add member" title="Add team member" submit={async () => {
          if (!pid) throw new Error("Choose a user, or paste a zid.");
          await api.post(`/api/v1/teams/${enc(id)}/members`, { principal_id: pid, role });
          setPid("");
          m.reload();
        }}>
          {() => (
            <>
              <PrincipalPicker value={pid} onChange={setPid} />
              <Field label="Role"><select value={role} onChange={(e) => setRole(e.target.value)}><option>member</option><option>maintainer</option></select></Field>
            </>
          )}
        </FormModal>
      }>
        <Table rows={m.data} rowKey={(x) => x.principal_id} empty="No members." cols={[
          { h: "Principal", c: (x) => <Link to={x.principal_type === "user" ? `/console/users/${enc(x.principal_id)}` : `/console/service-accounts/${enc(x.principal_id)}`}><Id id={x.principal_id} /></Link> },
          { h: "Type", c: (x) => <Badge>{x.principal_type}</Badge> },
          { h: "Role", c: (x) => <Badge tone={x.role === "maintainer" ? "accent" : undefined}>{x.role}</Badge> },
          { h: "", cls: "right", c: (x) => <Confirm label="Remove" question="Remove from the team?" onConfirm={async () => { await api.del(`/api/v1/teams/${enc(id)}/members/${enc(x.principal_id)}`); m.reload(); }} /> },
        ]} />
      </Card>
      <Card title="Settings">
        <form className="stack" onSubmit={async (e) => { e.preventDefault(); if (f && (await a.run(() => api.patch(`/api/v1/teams/${enc(id)}`, { name: f.name, description: nul(f.description) })))) { setF(null); t.reload(); } }}>
          <div className="grid2">
            <Field label="Name"><input required value={f?.name ?? team.name} onChange={(e) => setF({ name: e.target.value, description: f?.description ?? team.description ?? "" })} /></Field>
            <Field label="Description"><input value={f?.description ?? team.description ?? ""} onChange={(e) => setF({ name: f?.name ?? team.name, description: e.target.value })} /></Field>
          </div>
          <ErrorText error={a.error} />
          <div className="row">
            <Confirm label="Delete team" question="Delete this team? Permissions granted to it are removed." onConfirm={async () => { await api.del(`/api/v1/teams/${enc(id)}`); nav(`/console/orgs/${enc(team.org_id)}/teams`); }} />
            <div className="spacer" />
            <Button type="submit" kind="primary" busy={a.busy} disabled={!f}>Save</Button>
          </div>
        </form>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------------------
// Service accounts

export function SaPanel({ orgId }: { orgId?: string }) {
  const nav = useNavigate();
  const sa = useLoad(() => api.list<any>("/api/v1/service-accounts" + qs({ org_id: orgId }), "service_accounts"), [orgId]);
  const [f, setF] = useState({ name: "", description: "", org_id: orgId ?? "" });
  return (
    <>
      <ErrorText error={sa.error} />
      <Card flush title="Service accounts" actions={
        <FormModal label="New service account" title="New service account" submit={async () => {
          const r = await api.post("/api/v1/service-accounts", { name: f.name, description: nul(f.description), org_id: f.org_id || undefined });
          nav(`/console/service-accounts/${enc(r.id)}`);
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
              <Field label="Description"><input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
              {!orgId ? <Field label="Owning organization"><OrgSelect value={f.org_id} onChange={(v) => setF({ ...f, org_id: v })} allowNone /></Field> : null}
            </>
          )}
        </FormModal>
      }>
        <Table rows={sa.data} rowKey={(x) => x.id} empty="No service accounts. Use them for automation; they authenticate with access tokens." cols={[
          { h: "Name", c: (x) => <Link to={`/console/service-accounts/${enc(x.id)}`}>{x.name}</Link> },
          { h: "Owner", c: (x) => <OrgName id={x.org_id} /> },
          { h: "Status", c: (x) => (x.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="good">active</Badge>) },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
        ]} />
      </Card>
    </>
  );
}

export function SaList() {
  return (
    <>
      <PageHead title="Service accounts" sub="Non-human principals for automation and integrations." />
      <SaPanel />
    </>
  );
}

export function SaDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const sa = useLoad(() => api.get(`/api/v1/service-accounts/${enc(id)}`), [id]);
  const tokens = useLoad(() => api.get(`/api/v1/service-accounts/${enc(id)}/tokens`).then((d) => items<any>(d, "tokens")), [id]);
  const [f, setF] = useState<{ name: string; description: string } | null>(null);
  const a = useAction();
  if (sa.error) return <ErrorText error={sa.error} />;
  if (!sa.data) return <Loading />;
  const x = sa.data;
  return (
    <>
      <PageHead crumbs={<Link to="/console/service-accounts">Service accounts</Link>} title={x.name} sub={<span className="row">{x.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="good">active</Badge>}<Id id={x.id} /></span>} />
      <Card flush title="Access tokens" actions={<CreateTokenButton path={`/api/v1/service-accounts/${enc(id)}/tokens`} onCreated={tokens.reload} />}>
        <TokenTable rows={tokens.data} onRevoke={async (tid) => { await api.del(`/api/v1/service-accounts/${enc(id)}/tokens/${enc(tid)}`); tokens.reload(); }} />
      </Card>
      <Card title="Settings">
        <form className="stack" onSubmit={async (e) => { e.preventDefault(); if (f && (await a.run(() => api.patch(`/api/v1/service-accounts/${enc(id)}`, { name: f.name, description: nul(f.description) })))) { setF(null); sa.reload(); } }}>
          <div className="kv"><div>Owner</div><div><OrgName id={x.org_id} /></div></div>
          <div className="grid2">
            <Field label="Name"><input required value={f?.name ?? x.name} onChange={(e) => setF({ name: e.target.value, description: f?.description ?? x.description ?? "" })} /></Field>
            <Field label="Description"><input value={f?.description ?? x.description ?? ""} onChange={(e) => setF({ name: f?.name ?? x.name, description: e.target.value })} /></Field>
          </div>
          <ErrorText error={a.error} />
          <div className="row">
            <Confirm kind={x.disabled ? "primary" : "danger"} label={x.disabled ? "Enable" : "Disable"} question={x.disabled ? "Enable this service account?" : "Disable this service account? Its tokens stop working."} onConfirm={async () => { await api.patch(`/api/v1/service-accounts/${enc(id)}`, { disabled: !x.disabled }); sa.reload(); }} />
            <Confirm label="Delete" question="Delete this service account and revoke its tokens?" onConfirm={async () => { await api.del(`/api/v1/service-accounts/${enc(id)}`); nav("/console/service-accounts"); }} />
            <div className="spacer" />
            <Button type="submit" kind="primary" busy={a.busy} disabled={!f}>Save</Button>
          </div>
        </form>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------------------
// Identity providers

const IDP_KINDS: [string, string][] = [
  ["google", "Google"], ["microsoft", "Microsoft Entra ID"], ["apple", "Sign in with Apple"], ["github", "GitHub"], ["gitlab", "GitLab"],
  ["facebook", "Facebook"], ["x", "X (Twitter)"], ["linkedin", "LinkedIn"], ["discord", "Discord"], ["slack", "Slack"], ["twitch", "Twitch"],
  ["amazon", "Login with Amazon"], ["spotify", "Spotify"], ["reddit", "Reddit"], ["zoom", "Zoom"], ["paypal", "PayPal"], ["atlassian", "Atlassian"],
  ["bitbucket", "Bitbucket"], ["dropbox", "Dropbox"], ["salesforce", "Salesforce"], ["yahoo", "Yahoo"], ["huggingface", "Hugging Face"],
  ["line", "LINE"], ["kakao", "Kakao"], ["naver", "NAVER"],
  ["okta", "Okta"], ["auth0", "Auth0"], ["onelogin", "OneLogin"], ["zitadel", "ZITADEL"], ["keycloak", "Keycloak"], ["cognito", "Amazon Cognito"],
  ["oidc", "OpenID Connect (generic)"], ["oauth2", "OAuth 2.0 (generic)"], ["saml", "SAML 2.0"], ["ldap", "LDAP / Active Directory"],
];
/** Hosted identity services found by their domain. */
const DOMAIN_KINDS: Record<string, string> = { okta: "example.okta.com", auth0: "example.us.auth0.com", onelogin: "example.onelogin.com", zitadel: "example.zitadel.cloud" };
/** Kinds whose issuer must or may be set, with a hint. */
const ISSUER_KINDS: Record<string, string> = {
  oidc: "Endpoints are discovered from the issuer.",
  keycloak: "The realm URL, e.g. https://sso.example.com/realms/main.",
  cognito: "https://cognito-idp.REGION.amazonaws.com/USER_POOL_ID.",
  gitlab: "Self-managed GitLab: your instance URL.",
  salesforce: "Optional: a My Domain or sandbox (https://test.salesforce.com) URL.",
  okta: "Optional: a custom authorization server, e.g. https://example.okta.com/oauth2/default.",
};

/** PEM blocks (or bare base64 certificates, one per paragraph). */
const certs = (s: string) => s.split(/(?<=-----END CERTIFICATE-----)|\n\s*\n/).map((x) => x.trim()).filter(Boolean);

function IdpForm({ idp, orgId, onDone }: { idp?: any; orgId?: string; onDone: () => void }) {
  const c = idp?.config ?? {};
  const [f, setF] = useState({
    kind: idp?.kind ?? "google",
    name: idp?.name ?? "",
    client_id: c.client_id ?? "",
    client_secret: "",
    issuer: c.issuer ?? "",
    domain: c.domain ?? "",
    authorization_endpoint: c.authorization_endpoint ?? "",
    token_endpoint: c.token_endpoint ?? "",
    userinfo_endpoint: c.userinfo_endpoint ?? "",
    scopes: (c.scopes ?? []).join(" "),
    button_label: c.button_label ?? "",
    microsoft_tenant: c.microsoft_tenant ?? "",
    apple_team_id: c.apple_team_id ?? "",
    apple_key_id: c.apple_key_id ?? "",
    saml_metadata: "",
    saml_entity_id: c.saml_entity_id ?? "",
    saml_sso_url: c.saml_sso_url ?? "",
    saml_slo_url: c.saml_slo_url ?? "",
    saml_certificates: (c.saml_certificates ?? []).join("\n\n"),
    ldap_url: c.ldap_url ?? "",
    ldap_start_tls: c.ldap_start_tls ?? false,
    ldap_bind_dn: c.ldap_bind_dn ?? "",
    ldap_base_dn: c.ldap_base_dn ?? "",
    ldap_user_filter: c.ldap_user_filter ?? "",
    ldap_user_dn_template: c.ldap_user_dn_template ?? "",
    ldap_id_attribute: c.ldap_id_attribute ?? "",
    trust_email: c.trust_email ?? false,
    jit_users: c.jit_users ?? true,
    link_by_email: c.link_by_email ?? false,
    email_domains: (idp?.email_domains ?? []).join("\n"),
    enabled: idp?.enabled ?? true,
    org_id: idp?.org_id ?? orgId ?? "",
  });
  const a = useAction();
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setF({ ...f, [k]: e.target.value });
  const generic = f.kind === "oidc" || f.kind === "oauth2";
  const saml = f.kind === "saml";
  const ldap = f.kind === "ldap";
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      const config = {
        ...c,
        client_id: f.client_id,
        issuer: nul(f.issuer),
        domain: nul(f.domain),
        authorization_endpoint: nul(f.authorization_endpoint),
        token_endpoint: nul(f.token_endpoint),
        userinfo_endpoint: nul(f.userinfo_endpoint),
        scopes: f.scopes.split(/[\s,]+/).filter(Boolean),
        button_label: nul(f.button_label),
        microsoft_tenant: nul(f.microsoft_tenant),
        apple_team_id: nul(f.apple_team_id),
        apple_key_id: nul(f.apple_key_id),
        ...(saml
          ? f.saml_metadata.trim()
            ? { saml_metadata: f.saml_metadata }
            : { saml_entity_id: nul(f.saml_entity_id), saml_sso_url: nul(f.saml_sso_url), saml_slo_url: nul(f.saml_slo_url), saml_certificates: certs(f.saml_certificates) }
          : {}),
        ...(ldap
          ? {
              ldap_url: nul(f.ldap_url),
              ldap_start_tls: f.ldap_start_tls,
              ldap_bind_dn: nul(f.ldap_bind_dn),
              ldap_base_dn: nul(f.ldap_base_dn),
              ldap_user_filter: nul(f.ldap_user_filter),
              ldap_user_dn_template: nul(f.ldap_user_dn_template),
              ldap_id_attribute: nul(f.ldap_id_attribute),
            }
          : {}),
        trust_email: f.trust_email,
        jit_users: f.jit_users,
        link_by_email: f.link_by_email,
      };
      const body: any = { name: f.name, config, email_domains: lines(f.email_domains), enabled: f.enabled };
      if (f.client_secret) body.client_secret = f.client_secret;
      const ok = await a.run(() => (idp ? api.patch(`/api/v1/idps/${enc(idp.id)}`, body) : api.post("/api/v1/idps", { ...body, kind: f.kind, org_id: f.org_id || undefined })));
      if (ok) onDone();
    }}>
      {!idp ? (
        <div className="grid2">
          <Field label="Provider"><select value={f.kind} onChange={set("kind")}>{IDP_KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></Field>
          {!orgId ? <Field label="Organization" hint="Org-level providers are offered on that org's login."><OrgSelect value={f.org_id} onChange={(v) => setF({ ...f, org_id: v })} allowNone /></Field> : null}
        </div>
      ) : null}
      <Field label="Name"><input required value={f.name} onChange={set("name")} placeholder={IDP_KINDS.find(([k]) => k === f.kind)?.[1]} /></Field>
      {saml ? (
        <>
          {idp?.saml ? (
            <div className="kv small">
              <div>SP entity ID</div><div className="row"><code>{idp.saml.sp_entity_id}</code><Copy text={idp.saml.sp_entity_id} /></div>
              <div>ACS URL</div><div className="row"><code>{idp.saml.acs_url}</code><Copy text={idp.saml.acs_url} /></div>
              <div>Single Logout URL</div><div className="row"><code>{idp.saml.slo_url}</code><Copy text={idp.saml.slo_url} /></div>
              <div>SP metadata</div><div className="row"><a href={idp.saml.metadata_url} target="_blank" rel="noreferrer">{idp.saml.metadata_url}</a></div>
            </div>
          ) : <p className="small muted">After creating the provider, give the IdP the SP metadata URL shown here: it carries the entity ID, ACS and Single Logout URLs and the SP certificate, which signs requests and receives encrypted assertions.</p>}
          <Field label="IdP metadata XML" hint="Paste the IdP's metadata to fill in the fields below, or set them by hand."><textarea rows={3} value={f.saml_metadata} onChange={set("saml_metadata")} /></Field>
          {!f.saml_metadata.trim() ? (
            <>
              <div className="grid2">
                <Field label="IdP entity ID"><input value={f.saml_entity_id} onChange={set("saml_entity_id")} /></Field>
                <Field label="SSO URL (HTTP-Redirect)"><input type="url" value={f.saml_sso_url} onChange={set("saml_sso_url")} /></Field>
              </div>
              <Field label="Single Logout URL (HTTP-Redirect)" hint="Optional: enables Single Logout with the IdP."><input type="url" value={f.saml_slo_url} onChange={set("saml_slo_url")} /></Field>
              <Field label="Signing certificates" hint="PEM. Add the new one next to the old one during a rotation."><textarea rows={4} value={f.saml_certificates} onChange={set("saml_certificates")} /></Field>
            </>
          ) : null}
          <Check label="The IdP only asserts verified email addresses" checked={f.trust_email} onChange={(v) => setF({ ...f, trust_email: v })} />
        </>
      ) : ldap ? (
        <>
          <p className="small muted">A directory is not a button: when a password does not match a local account, the directory is tried with the same login name and password.</p>
          <div className="grid2">
            <Field label="Server URL" hint="ldaps://host:636, or ldap://host with StartTLS."><input required value={f.ldap_url} onChange={set("ldap_url")} placeholder="ldaps://ldap.example.com" /></Field>
            <Field label="Unique ID attribute" hint="Default entryUUID (objectGUID for Active Directory)."><input value={f.ldap_id_attribute} onChange={set("ldap_id_attribute")} /></Field>
          </div>
          <Check label="Use StartTLS (for ldap:// URLs)" checked={f.ldap_start_tls} onChange={(v) => setF({ ...f, ldap_start_tls: v })} />
          <div className="grid2">
            <Field label="Search base DN" hint="Where users are searched."><input value={f.ldap_base_dn} onChange={set("ldap_base_dn")} placeholder="ou=people,dc=example,dc=com" /></Field>
            <Field label="User filter" hint="Optional; {login} is the escaped login name."><input value={f.ldap_user_filter} onChange={set("ldap_user_filter")} placeholder="(|(uid={login})(mail={login}))" /></Field>
            <Field label="Service account DN" hint="Optional: binds before searching. Empty: anonymous search."><input value={f.ldap_bind_dn} onChange={set("ldap_bind_dn")} /></Field>
            <Field label="Service account password" hint={idp?.has_client_secret ? "Leave empty to keep the current password." : undefined}><input type="password" autoComplete="off" value={f.client_secret} onChange={set("client_secret")} /></Field>
          </div>
          <Field label="User DN template" hint="Instead of searching: bind directly as this DN, e.g. uid={login},ou=people,dc=example,dc=com."><input value={f.ldap_user_dn_template} onChange={set("ldap_user_dn_template")} /></Field>
          <Check label="The directory's email addresses are verified" checked={f.trust_email} onChange={(v) => setF({ ...f, trust_email: v })} />
        </>
      ) : (
        <div className="grid2">
          <Field label="Client ID"><input required value={f.client_id} onChange={set("client_id")} /></Field>
          <Field label={f.kind === "apple" ? "Private key (.p8)" : "Client secret"} hint={idp?.has_client_secret ? "Leave empty to keep the current secret." : undefined}>{f.kind === "apple" ? <textarea rows={4} autoComplete="off" value={f.client_secret} onChange={set("client_secret")} /> : <input type="password" autoComplete="off" value={f.client_secret} onChange={set("client_secret")} />}</Field>
        </div>
      )}
      {f.kind === "apple" ? (
        <div className="grid2">
          <Field label="Team ID"><input required value={f.apple_team_id} onChange={set("apple_team_id")} /></Field>
          <Field label="Key ID" hint="The Sign in with Apple key; paste its .p8 file as the client secret, and use the Services ID as client ID."><input required value={f.apple_key_id} onChange={set("apple_key_id")} /></Field>
        </div>
      ) : null}
      {f.kind === "microsoft" ? <Field label="Directory (tenant) ID" hint="Or common / organizations."><input value={f.microsoft_tenant} onChange={set("microsoft_tenant")} /></Field> : null}
      {f.kind in DOMAIN_KINDS ? <Field label="Domain" hint="Your tenant's host name."><input value={f.domain} onChange={set("domain")} placeholder={DOMAIN_KINDS[f.kind]} /></Field> : null}
      {generic || f.kind in ISSUER_KINDS ? <Field label="Issuer URL" hint={ISSUER_KINDS[f.kind] ?? "Endpoints are discovered from the issuer."}><input type="url" required={f.kind === "keycloak" || f.kind === "cognito"} value={f.issuer} onChange={set("issuer")} /></Field> : null}
      {f.kind === "oauth2" ? (
        <div className="grid2">
          <Field label="Authorization endpoint"><input type="url" value={f.authorization_endpoint} onChange={set("authorization_endpoint")} /></Field>
          <Field label="Token endpoint"><input type="url" value={f.token_endpoint} onChange={set("token_endpoint")} /></Field>
          <Field label="Userinfo endpoint"><input type="url" value={f.userinfo_endpoint} onChange={set("userinfo_endpoint")} /></Field>
        </div>
      ) : null}
      <div className="grid2">
        {!saml && !ldap ? <Field label="Scopes" hint="Space separated. Empty: provider defaults."><input value={f.scopes} onChange={set("scopes")} /></Field> : null}
        {!ldap ? <Field label="Button label"><input value={f.button_label} onChange={set("button_label")} placeholder={`Continue with ${f.name || "…"}`} /></Field> : null}
      </div>
      {!ldap ? <Field label="Email domains" hint="Home-realm discovery: users with these domains are sent to this provider. One per line."><textarea rows={2} value={f.email_domains} onChange={set("email_domains")} /></Field> : null}
      {!saml && !ldap ? <Check label="The provider only releases verified email addresses (e.g. Facebook, Amazon)" checked={f.trust_email} onChange={(v) => setF({ ...f, trust_email: v })} /> : null}
      <Check label="Create users on first sign-in" checked={f.jit_users} onChange={(v) => setF({ ...f, jit_users: v })} />
      <Check label="Link to existing users with the same verified email" checked={f.link_by_email} onChange={(v) => setF({ ...f, link_by_email: v })} />
      <Check label="Enabled" checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} />
      <ErrorText error={a.error} />
      <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>{idp ? "Save" : "Create"}</Button></div>
    </form>
  );
}

export function IdpPanel({ orgId }: { orgId?: string }) {
  const l = useLoad(() => api.get("/api/v1/idps" + qs({ org_id: orgId })).then((d) => items<any>(d, "idps")), [orgId]);
  const [edit, setEdit] = useState<any | "new" | null>(null);
  const redirect = l.data?.[0]?.redirect_uri ?? `${window.location.origin}/login/callback`;
  return (
    <>
      <ErrorText error={l.error} />
      <Card flush title="Identity providers" actions={<Button kind="primary" onClick={() => setEdit("new")}>Add provider</Button>}>
        <div style={{ padding: "0 16px 10px" }} className="row small muted">Redirect URI to register with OAuth/OIDC providers: <code>{redirect}</code><Copy text={redirect} /> SAML providers show their SP details under Edit.</div>
        <Table rows={l.data} rowKey={(x) => x.id} empty="No identity providers. Add Google, Microsoft, GitHub, GitLab, any OIDC provider, a SAML 2.0 IdP or an LDAP directory for social login and SSO." cols={[
          { h: "Name", c: (x) => x.name },
          { h: "Kind", c: (x) => <Badge>{x.kind}</Badge> },
          ...(orgId ? [] : [{ h: "Scope", c: (x: any) => <OrgName id={x.org_id} /> }]),
          { h: "Domains", c: (x) => <span className="small">{(x.email_domains ?? []).join(", ")}</span> },
          { h: "Status", c: (x) => (x.enabled ? <Badge tone="good">enabled</Badge> : <Badge>disabled</Badge>) },
          { h: "", cls: "right", c: (x) => (
            <div className="row end">
              <Button small onClick={() => setEdit(x)}>Edit</Button>
              <Confirm label="Delete" question={`Delete ${x.name}? Users linked only through it can no longer sign in with it.`} onConfirm={async () => { await api.del(`/api/v1/idps/${enc(x.id)}`); l.reload(); }} />
            </div>
          ) },
        ]} />
      </Card>
      {edit ? (
        <Modal title={edit === "new" ? "Add identity provider" : `Edit ${edit.name}`} onClose={() => setEdit(null)} wide>
          <IdpForm idp={edit === "new" ? undefined : edit} orgId={orgId} onDone={() => { setEdit(null); l.reload(); }} />
        </Modal>
      ) : null}
    </>
  );
}

export function IdpList() {
  return (
    <>
      <PageHead title="Identity providers" sub="Social login and enterprise single sign-on." />
      <IdpPanel />
    </>
  );
}

// ---------------------------------------------------------------------------
// SCIM

export function ScimPanel({ orgId }: { orgId?: string }) {
  const l = useLoad(() => api.get("/api/v1/scim-tokens" + qs({ org_id: orgId })), [orgId]);
  const [name, setName] = useState("");
  const [org, setOrg] = useState(orgId ?? "");
  const [secret, setSecret] = useState<{ token: string; base_url: string } | null>(null);
  const base: string = l.data?.base_url ?? `${window.location.origin}/scim/v2`;
  return (
    <>
      <ErrorText error={l.error} />
      <SecretModal label="SCIM token" value={secret?.token ?? null} extra={<div className="kv"><div>Base URL</div><div><code>{secret?.base_url}</code></div></div>} onClose={() => setSecret(null)} />
      <Card title="SCIM 2.0 provisioning">
        <p className="muted" style={{ marginTop: 0 }}>Connect Okta, Entra ID, OneLogin or JumpCloud to create, update and deactivate users and groups automatically.</p>
        <div className="kv">
          <div>Base URL</div><div className="row"><code>{base}</code><Copy text={base} /></div>
          <div>Authentication</div><div>HTTP header <code>Authorization: Bearer &lt;token&gt;</code></div>
          <div>Scope</div><div>{orgId ? "Users provisioned here become members of this organization; groups become its teams." : "Tenant-wide tokens manage every user. Org tokens manage that org's members and teams."}</div>
        </div>
      </Card>
      <Card flush title="Tokens" actions={
        <FormModal label="New token" title="New SCIM token" submit={async () => {
          const r = await api.post("/api/v1/scim-tokens", { name, org_id: org || undefined });
          setSecret({ token: r.token, base_url: r.base_url });
          setName("");
          l.reload();
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={name} onChange={(e) => setName(e.target.value)} placeholder="Okta" /></Field>
              {!orgId ? <Field label="Organization"><OrgSelect value={org} onChange={setOrg} allowNone noneLabel="Whole tenant" /></Field> : null}
            </>
          )}
        </FormModal>
      }>
        <Table rows={l.data ? items<any>(l.data, "scim_tokens") : undefined} rowKey={(x) => x.id} empty="No SCIM tokens." cols={[
          { h: "Name", c: (x) => x.name },
          ...(orgId ? [] : [{ h: "Scope", c: (x: any) => <OrgName id={x.org_id} /> }]),
          { h: "Status", c: (x) => (x.revoked_at ? <Badge tone="bad">revoked</Badge> : <Badge tone="good">active</Badge>) },
          { h: "Last used", c: (x) => <Time at={x.last_used_at} /> },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
          { h: "", cls: "right", c: (x) => (x.revoked_at ? null : <Confirm label="Revoke" question="Revoke this token? Provisioning through it stops." onConfirm={async () => { await api.del(`/api/v1/scim-tokens/${enc(x.id)}`); l.reload(); }} />) },
        ]} />
      </Card>
    </>
  );
}

export function ScimTokens() {
  return (
    <>
      <PageHead title="SCIM provisioning" />
      <Alert kind="info">Tip: create an organization-scoped token from the organization's SCIM tab to provision only its members.</Alert>
      <div style={{ height: 14 }} />
      <ScimPanel />
    </>
  );
}
