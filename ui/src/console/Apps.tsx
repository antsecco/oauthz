import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError, api, enc, qs } from "../lib/api";
import { items, useMe } from "../lib/me";
import { Badge, Button, Card, Check, Confirm, Copy, ErrorText, Field, Id, Loading, Modal, PageHead, SecretOnce, Table, Time, lines, useAction, useLoad } from "../components/ui";
import { FormModal, slugify } from "./forms";
import { OrgSelect, useOrgs } from "./Orgs";

const APP_TYPES: [string, string, string][] = [
  ["web", "Web application", "Server-side app that can keep a client secret."],
  ["spa", "Single-page app", "Browser app; public client with PKCE."],
  ["native", "Native / mobile", "Desktop or mobile app; public client with PKCE."],
  ["service", "Machine to machine", "Backend service using the client credentials grant."],
];
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const CIBA_GRANT = "urn:openid:params:grant-type:ciba";
const GRANTS: [string, string][] = [
  ["authorization_code", "authorization_code"],
  ["refresh_token", "refresh_token"],
  ["client_credentials", "client_credentials"],
  [DEVICE_GRANT, "device_code"],
  [EXCHANGE_GRANT, "token-exchange"],
  [CIBA_GRANT, "ciba"],
];
const CONFIDENTIAL_ONLY = ["client_credentials", EXCHANGE_GRANT, CIBA_GRANT];
const grantLabel = (g: string) => GRANTS.find(([v]) => v === g)?.[1] ?? g;

export interface ProjectOption {
  id: string;
  org_id: string;
  name: string;
  slug: string;
}

export function CreateProject({ orgId, onCreated }: { orgId?: string; onCreated: (project: ProjectOption) => void }) {
  const [f, setF] = useState({ name: "", slug: "", org_id: orgId ?? "", touched: false });
  return (
    <FormModal label="New project" title="New project" submit={async () => {
      const r = await api.post<ProjectOption>("/api/v1/projects", { org_id: f.org_id, name: f.name, slug: f.slug });
      onCreated(r);
    }}>
      {() => (
        <>
          <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value, slug: f.touched ? f.slug : slugify(e.target.value) })} /></Field>
          <Field label="Slug"><input required value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value, touched: true })} /></Field>
          {!orgId ? <Field label="Organization"><OrgSelect value={f.org_id} onChange={(v) => setF({ ...f, org_id: v })} /></Field> : null}
        </>
      )}
    </FormModal>
  );
}

export function ProjectsPanel({ orgId }: { orgId?: string }) {
  const nav = useNavigate();
  const orgs = useOrgs();
  const p = useLoad(() => api.list<any>("/api/v1/projects" + qs({ org_id: orgId }), "projects"), [orgId]);
  const orgName = (id: string) => orgs.data?.find((o) => o.id === id)?.name ?? id;
  return (
    <>
      <ErrorText error={p.error} />
      <Card flush title="Projects" actions={
        <CreateProject key={orgId} orgId={orgId} onCreated={(project) => nav(`/console/projects/${enc(project.id)}`)} />
      }>
        <Table rows={p.data} rowKey={(x) => x.id} empty="No projects yet. A project groups the applications of one product." cols={[
          { h: "Name", c: (x) => <Link to={`/console/projects/${enc(x.id)}`}>{x.name}</Link> },
          { h: "Slug", c: (x) => <code>{x.slug}</code> },
          ...(orgId ? [] : [{ h: "Organization", c: (x: any) => <Link to={`/console/orgs/${enc(x.org_id)}`}>{orgName(x.org_id)}</Link> }]),
        ]} />
      </Card>
    </>
  );
}

export function ProjectList() {
  return (
    <>
      <PageHead title="Projects" sub="Projects group the OAuth clients of an organization." />
      <ProjectsPanel />
    </>
  );
}

export function DirectApps({ orgId }: { orgId?: string }) {
  const nav = useNavigate();
  const { me } = useMe();
  const query = orgId ? { org_id: orgId } : { scope: "tenant" };
  const apps = useLoad(() => api.list<any>("/api/v1/apps" + qs(query), "apps"), [orgId]);
  const permission = useLoad(() => orgId
    ? api.post<{ allowed: boolean }>("/api/v1/authz/check", { object: `org:${orgId}`, relation: "can_manage" })
    : Promise.resolve({ allowed: me.permissions.tenant_admin }), [orgId, me.permissions.tenant_admin]);
  const endpoint = orgId ? `/api/v1/orgs/${enc(orgId)}/apps` : "/api/v1/apps";
  const create = permission.data?.allowed && !me.impersonation
    ? <CreateApp endpoint={endpoint} onCreated={(app) => nav(`/console/apps/${enc(app.id)}`, { state: { secret: app.client_secret } })} />
    : null;
  return (
    <>
      {!orgId ? <PageHead title="Applications" sub="Clients that belong to the whole tenant. Organization and project clients live under their organization." actions={create} /> : null}
      <ErrorText error={apps.error} />
      <Card flush title={orgId ? "Organization applications" : undefined} actions={orgId ? create : undefined}>
        <Table rows={apps.data} rowKey={(app) => app.id} empty="No applications yet." cols={[
          { h: "Name", c: (app) => <Link to={`/console/apps/${enc(app.id)}`}>{app.name}</Link> },
          { h: "Type", c: (app) => <Badge>{app.app_type}</Badge> },
          { h: "Client ID", c: (app) => <Id id={app.client_id} /> },
        ]} />
      </Card>
    </>
  );
}

export function ProjectDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const p = useLoad(() => api.get(`/api/v1/projects/${enc(id)}`), [id]);
  const apps = useLoad(() => api.list<any>(`/api/v1/projects/${enc(id)}/apps`, "apps"), [id]);
  const [name, setName] = useState<string | null>(null);
  const a = useAction();
  if (p.error) return <ErrorText error={p.error} />;
  if (!p.data) return <Loading />;
  return (
    <>
      <PageHead crumbs={<><Link to="/console/projects">Projects</Link> / <Link to={`/console/orgs/${enc(p.data.org_id)}/projects`}>organization</Link></>} title={p.data.name} sub={<code>{p.data.slug}</code>} actions={<CreateApp endpoint={`/api/v1/projects/${enc(id)}/apps`} onCreated={(app) => nav(`/console/apps/${enc(app.id)}`, { state: { secret: app.client_secret } })} />} />
      <Card flush title="Applications">
        <Table rows={apps.data} rowKey={(x) => x.id} empty="No applications yet." cols={[
          { h: "Name", c: (x) => <Link to={`/console/apps/${enc(x.id)}`}>{x.name}</Link> },
          { h: "Type", c: (x) => <Badge>{x.app_type}</Badge> },
          { h: "Client ID", c: (x) => <Id id={x.client_id} /> },
          { h: "Grants", c: (x) => <div className="chips">{x.grant_types.map((g: string) => <Badge key={g}>{grantLabel(g)}</Badge>)}</div> },
        ]} />
      </Card>
      <ProjectMembers projectId={id} />
      <RegistrationTokens projectId={id} />
      <Card title="Settings">
        <form className="row" onSubmit={async (e) => { e.preventDefault(); if (await a.run(() => api.patch(`/api/v1/projects/${enc(id)}`, { name }))) { setName(null); p.reload(); } }}>
          <input style={{ maxWidth: 360 }} value={name ?? p.data.name} onChange={(e) => setName(e.target.value)} required />
          <Button type="submit" kind="primary" busy={a.busy} disabled={name === null}>Rename</Button>
          <div className="spacer" />
          <Confirm label="Delete project" confirmText={p.data.slug} question="Delete this project and all of its applications? Their clients stop working immediately." onConfirm={async () => { await api.del(`/api/v1/projects/${enc(id)}`); nav("/console/projects"); }} />
        </form>
        <ErrorText error={a.error} />
      </Card>
    </>
  );
}

function ProjectMembers({ projectId }: { projectId: string }) {
  const path = `/api/v1/projects/${enc(projectId)}/members`;
  const members = useLoad(() => api.list<{ user_id: string; roles: string[] }>(path, "members"), [path]);
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState("viewer");
  if (members.error instanceof ApiError && members.error.status === 403) return null;
  return (
    <Card title="Project access" actions={
      <FormModal label="Set project role" title="Set project role" submit={async () => {
        await api.put(`${path}/${enc(userId.trim())}`, { role });
        setUserId("");
        setRole("viewer");
        members.reload();
      }}>
        {() => (
          <>
            <Field label="User ID" hint="Paste the user's ID from their account or the organization members list.">
              <input required value={userId} onChange={(e) => setUserId(e.target.value)} />
            </Field>
            <Field label="Role">
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                <option value="viewer">Viewer</option>
                <option value="editor">Editor</option>
                <option value="owner">Owner</option>
              </select>
            </Field>
          </>
        )}
      </FormModal>
    }>
      <ErrorText error={members.error} />
      <Table rows={members.data} rowKey={(m) => m.user_id} empty="No direct project roles." cols={[
        { h: "User", c: (m) => <Id id={m.user_id} /> },
        { h: "Roles", c: (m) => m.roles.join(", ") },
        { h: "", cls: "right", c: (m) => <Confirm label="Remove" question="Remove this user's direct project roles?" onConfirm={async () => {
          await api.del(`${path}/${enc(m.user_id)}`);
          members.reload();
        }} /> },
      ]} />
    </Card>
  );
}

/** Initial access tokens for dynamic client registration (RFC 7591). */
function RegistrationTokens({ projectId }: { projectId: string }) {
  const l = useLoad(() => api.get(`/api/v1/projects/${enc(projectId)}/registration-tokens`), [projectId]);
  const [f, setF] = useState({ name: "", days: "", uses: "" });
  const [secret, setSecret] = useState<string | null>(null);
  const endpoint: string = l.data?.registration_endpoint ?? `${window.location.origin}/oauth/register`;
  const status = (x: any) => {
    if (x.revoked_at) return <Badge tone="bad">revoked</Badge>;
    if (x.expires_at && new Date(x.expires_at) <= new Date()) return <Badge tone="bad">expired</Badge>;
    if (x.max_uses !== null && x.uses >= x.max_uses) return <Badge>used up</Badge>;
    return <Badge tone="good">active</Badge>;
  };
  // Only project editors manage registration tokens.
  if (l.error instanceof ApiError && l.error.status === 403) return null;
  return (
    <>
      {secret ? (
        <Modal title="New registration token" onClose={() => setSecret(null)}>
          <div className="stack">
            <SecretOnce label="registration token" value={secret} />
            <div className="kv"><div>Registration endpoint</div><div><code>{endpoint}</code></div></div>
            <div className="row end"><Button kind="primary" onClick={() => setSecret(null)}>Done</Button></div>
          </div>
        </Modal>
      ) : null}
      <Card flush title="Registration tokens" actions={
        <FormModal label="New registration token" title="New registration token" submit={async () => {
          const r = await api.post(`/api/v1/projects/${enc(projectId)}/registration-tokens`, {
            name: f.name,
            expires_in: f.days ? Number(f.days) * 86400 : undefined,
            max_uses: f.uses ? Number(f.uses) : undefined,
          });
          setSecret(r.token);
          setF({ name: "", days: "", uses: "" });
          l.reload();
        }}>
          {() => (
            <>
              <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Partner onboarding" /></Field>
              <Field label="Expires after (days)" hint="Leave empty for a token that does not expire."><input type="number" min={1} max={366} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} /></Field>
              <Field label="Registrations allowed" hint="Leave empty for no limit."><input type="number" min={1} value={f.uses} onChange={(e) => setF({ ...f, uses: e.target.value })} /></Field>
            </>
          )}
        </FormModal>
      }>
        <div className="card-note muted small">
          Apps register themselves at <code>{endpoint}</code> <Copy text={endpoint} /> with a token as <code>Authorization: Bearer &lt;token&gt;</code> (RFC 7591), and land in this project.
        </div>
        <ErrorText error={l.error} />
        <Table rows={l.data ? items<any>(l.data, "registration_tokens") : undefined} rowKey={(x) => x.id} empty="No registration tokens." cols={[
          { h: "Name", c: (x) => x.name },
          { h: "Status", c: status },
          { h: "Uses", c: (x) => (x.max_uses === null ? `${x.uses}` : `${x.uses} / ${x.max_uses}`) },
          { h: "Expires", c: (x) => (x.expires_at ? <Time at={x.expires_at} /> : "never") },
          { h: "Last used", c: (x) => <Time at={x.last_used_at} /> },
          { h: "", cls: "right", c: (x) => (x.revoked_at ? null : <Confirm label="Revoke" question="Revoke this token? Apps it registered keep working." onConfirm={async () => { await api.del(`/api/v1/registration-tokens/${enc(x.id)}`); l.reload(); }} />) },
        ]} />
      </Card>
    </>
  );
}

function CreateApp({ endpoint, onCreated }: { endpoint: string; onCreated: (app: any) => void }) {
  const [f, setF] = useState({ name: "", app_type: "web", redirect_uris: "", post_logout: "", require_consent: false });
  return (
    <FormModal label="New application" title="New application" submit={async () => {
      const app = await api.post(endpoint, {
        name: f.name,
        app_type: f.app_type,
        redirect_uris: lines(f.redirect_uris),
        post_logout_redirect_uris: lines(f.post_logout),
        require_consent: f.require_consent,
      });
      onCreated(app);
    }}>
      {() => (
        <>
          <Field label="Name"><input autoFocus required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <fieldset className="stack" style={{ border: 0, margin: 0, padding: 0, gap: 6 }}>
            <legend>Type</legend>
              {APP_TYPES.map(([v, l, d]) => (
                // The label's text is in the nested <strong> and <span>.
                // oxlint-disable-next-line jsx-a11y/label-has-associated-control
                <label key={v} className="check" style={{ alignItems: "flex-start" }}>
                  <input type="radio" name="app_type" aria-label={l} checked={f.app_type === v} onChange={() => setF({ ...f, app_type: v })} />
                  <span><strong>{l}</strong> <span className="muted small">{d}</span></span>
                </label>
              ))}
          </fieldset>
          {f.app_type !== "service" ? (
            <>
              <Field label="Redirect URIs" hint="One per line. Exact match; https required outside development."><textarea rows={3} required value={f.redirect_uris} onChange={(e) => setF({ ...f, redirect_uris: e.target.value })} placeholder="https://app.example.com/callback" /></Field>
              <Field label="Post-logout redirect URIs" hint="One per line (optional)."><textarea rows={2} value={f.post_logout} onChange={(e) => setF({ ...f, post_logout: e.target.value })} /></Field>
        <Check label="Ask users for consent" checked={f.require_consent} onChange={(v) => setF({ ...f, require_consent: v })} />
            </>
          ) : null}
        </>
      )}
    </FormModal>
  );
}

export function AppDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const app = useLoad(() => api.get(`/api/v1/apps/${enc(id)}`), [id]);
  const [secret, setSecret] = useState<string | null>(() => (history.state?.usr?.secret as string | undefined) ?? null);
  if (app.error) return <ErrorText error={app.error} />;
  if (!app.data) return <Loading />;
  const x = app.data;
  const issuer = window.location.origin;
  const parent = x.project_id ? `/console/projects/${enc(x.project_id)}` : x.org_id ? `/console/orgs/${enc(x.org_id)}/apps` : "/console/apps";
  const parentLabel = x.project_id ? "Project" : x.org_id ? "Organization applications" : "Applications";
  return (
    <>
      <PageHead crumbs={<>{x.project_id ? <><Link to="/console/projects">Projects</Link> / </> : null}<Link to={parent}>{parentLabel}</Link></>} title={x.name} sub={<Badge>{x.app_type}</Badge>} />
      {secret ? (
        <Modal title="Client secret" onClose={() => setSecret(null)}>
          <div className="stack">
            <SecretOnce label="client secret" value={secret} />
            <div className="row end"><Button kind="primary" onClick={() => setSecret(null)}>Done</Button></div>
          </div>
        </Modal>
      ) : null}
      <Card title="Credentials">
        <div className="kv">
          <div>Client ID</div>
          <div className="row"><code>{x.client_id}</code><Copy text={x.client_id} /></div>
          <div>Client type</div>
          <div>{x.confidential ? "Confidential (client secret)" : "Public (PKCE)"}</div>
          {x.confidential ? (
            <>
              <div>Client secret</div>
              <div><Confirm kind="primary" label="Rotate secret" question="Generate a new client secret? The old one stops working immediately." onConfirm={async () => {
                const r = await api.post<{ client_secret: string }>(`/api/v1/apps/${enc(id)}/secret`);
                setSecret(r.client_secret);
              }} /></div>
            </>
          ) : null}
          <div>Issuer</div>
          <div className="row"><code>{issuer}</code><Copy text={issuer} /></div>
          <div>Discovery</div>
          <div><code>{issuer}/.well-known/openid-configuration</code></div>
        </div>
      </Card>
      <AppForm app={x} onSaved={app.reload} />
      <Card title="Danger zone">
        <div className="row between">
          <span className="muted">Deleting the application revokes all of its tokens.</span>
          <Confirm label="Delete application" confirmText={x.name} question="Delete this application? Every user signed in through it is signed out." onConfirm={async () => { await api.del(`/api/v1/apps/${enc(id)}`); nav(parent); }} />
        </div>
      </Card>
    </>
  );
}

/** RFC 8705 §2.1.2: the certificate subject fields of `tls_client_auth`. */
const TLS_SUBJECTS: [string, string][] = [
  ["tls_client_auth_subject_dn", "Subject DN (RFC 4514)"],
  ["tls_client_auth_san_dns", "SAN: DNS name"],
  ["tls_client_auth_san_uri", "SAN: URI"],
  ["tls_client_auth_san_ip", "SAN: IP address"],
  ["tls_client_auth_san_email", "SAN: email address"],
];

function AppForm({ app, onSaved }: { app: any; onSaved: () => void }) {
  const tlsSubject = TLS_SUBJECTS.find(([k]) => app[k])?.[0] ?? TLS_SUBJECTS[0][0];
  const [f, setF] = useState({
    name: app.name,
    description: app.description ?? "",
    redirect_uris: (app.redirect_uris ?? []).join("\n"),
    post_logout: (app.post_logout_redirect_uris ?? []).join("\n"),
    scopes: (app.allowed_scopes ?? []).join(" "),
    grants: app.grant_types as string[],
    allowed_orgs: app.allowed_orgs as string[],
    require_consent: !!app.require_consent,
    backchannel: app.backchannel_logout_uri ?? "",
    frontchannel: app.frontchannel_logout_uri ?? "",
    auth_method: app.token_endpoint_auth_method ?? "",
    jwks: app.jwks ? JSON.stringify(app.jwks, null, 2) : "",
    require_dpop: !!app.require_dpop,
    require_par: !!app.require_par,
    require_signed_request_object: !!app.require_signed_request_object,
    resource_uri: app.resource_uri ?? "",
    detail_types: (app.authorization_details_types ?? []).join(" "),
    tls_subject: tlsSubject,
    tls_value: (app[tlsSubject] as string | null) ?? "",
    cert_bound: !!app.tls_client_certificate_bound_access_tokens,
    ciba_mode: (app.backchannel_token_delivery_mode as string | null) ?? "poll",
    ciba_endpoint: app.backchannel_client_notification_endpoint ?? "",
    ciba_notify: (app.backchannel_user_notification as string | undefined) ?? "email",
  });
  const [jwksError, setJwksError] = useState<string | null>(null);
  const [addOrg, setAddOrg] = useState("");
  const orgs = useOrgs();
  const a = useAction();
  const [saved, setSaved] = useState(false);
  return (
    <Card title="Configuration">
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        let jwks: unknown = null;
        if (f.jwks.trim()) {
          try {
            jwks = JSON.parse(f.jwks);
          } catch {
            setJwksError("The key set is not valid JSON.");
            return;
          }
        }
        setJwksError(null);
        const ok = await a.run(() => api.patch(`/api/v1/apps/${enc(app.id)}`, {
          name: f.name,
          description: f.description.trim() || null,
          redirect_uris: lines(f.redirect_uris),
          post_logout_redirect_uris: lines(f.post_logout),
          allowed_scopes: f.scopes.split(/[\s,]+/).filter(Boolean),
          grant_types: f.grants,
          allowed_orgs: f.allowed_orgs,
          require_consent: f.require_consent,
          backchannel_logout_uri: f.backchannel.trim() || null,
          frontchannel_logout_uri: f.frontchannel.trim() || null,
          token_endpoint_auth_method: f.auth_method || null,
          jwks,
          require_dpop: f.require_dpop,
          require_par: f.require_par,
          require_signed_request_object: f.require_signed_request_object,
          resource_uri: f.resource_uri || null,
          authorization_details_types: f.detail_types.split(/[\s,]+/).filter(Boolean),
          // Exactly one subject with tls_client_auth, none otherwise. A DN
          // keeps trailing spaces, which RFC 4514 escapes (`CN=a\ `).
          ...Object.fromEntries(TLS_SUBJECTS.map(([k]) => [k, f.auth_method === "tls_client_auth" && k === f.tls_subject && f.tls_value.trim()
            ? (k === "tls_client_auth_subject_dn" ? f.tls_value.trimStart() : f.tls_value.trim()) : null])),
          tls_client_certificate_bound_access_tokens: f.cert_bound,
          // CIBA settings only mean something with the grant; ping needs its endpoint.
          ...(f.grants.includes(CIBA_GRANT)
            ? {
                backchannel_token_delivery_mode: f.ciba_mode,
                backchannel_client_notification_endpoint: f.ciba_mode === "ping" ? f.ciba_endpoint.trim() || null : null,
                backchannel_user_notification: f.ciba_notify,
              }
            : { backchannel_token_delivery_mode: null, backchannel_client_notification_endpoint: null }),
        }));
        if (ok) { setSaved(true); onSaved(); }
      }}>
        <div className="grid2">
          <Field label="Name"><input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Description"><input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        </div>
        <Field label="Grant types">
          <div className="chips">
            {GRANTS.map(([g, label]) => (
              <Check key={g} label={label} disabled={CONFIDENTIAL_ONLY.includes(g) && !app.confidential} checked={f.grants.includes(g)} onChange={(v) => setF({ ...f, grants: v ? [...f.grants, g] : f.grants.filter((x) => x !== g) })} />
            ))}
          </div>
        </Field>
        {f.grants.includes(CIBA_GRANT) ? (
          <div className="grid2">
            <Field label="Backchannel token delivery (CIBA)" hint="poll: the app polls the token endpoint; ping: it is also called back once the user decides.">
              <select value={f.ciba_mode} onChange={(e) => setF({ ...f, ciba_mode: e.target.value })}>
                <option value="poll">poll</option>
                <option value="ping">ping</option>
              </select>
            </Field>
            <Field label="Notify the user by" hint="actions: send nothing; deliver the audited request event through an Actions target instead.">
              <select value={f.ciba_notify} onChange={(e) => setF({ ...f, ciba_notify: e.target.value })}>
                <option value="email">email</option>
                <option value="sms">SMS</option>
                <option value="actions">Actions webhook</option>
              </select>
            </Field>
            {f.ciba_mode === "ping" ? (
              <Field label="Client notification endpoint" hint="Called with the auth_req_id and the request's client_notification_token.">
                <input type="url" required value={f.ciba_endpoint} onChange={(e) => setF({ ...f, ciba_endpoint: e.target.value })} />
              </Field>
            ) : null}
          </div>
        ) : null}
        <div className="grid2">
          <Field label="Redirect URIs" hint="One per line."><textarea rows={4} value={f.redirect_uris} onChange={(e) => setF({ ...f, redirect_uris: e.target.value })} /></Field>
          <Field label="Post-logout redirect URIs" hint="One per line."><textarea rows={4} value={f.post_logout} onChange={(e) => setF({ ...f, post_logout: e.target.value })} /></Field>
        </div>
        <Field label="Allowed scopes" hint="Space separated. Empty: the standard OIDC scopes."><input value={f.scopes} onChange={(e) => setF({ ...f, scopes: e.target.value })} placeholder="openid profile email offline_access" /></Field>
        <Field label="Back-channel logout URI" hint="Receives a signed logout token when a user's session ends."><input type="url" value={f.backchannel} onChange={(e) => setF({ ...f, backchannel: e.target.value })} /></Field>
        <Field label="Front-channel logout URI" hint="Loaded in a hidden frame of the sign-out page, with iss and sid."><input type="url" value={f.frontchannel} onChange={(e) => setF({ ...f, frontchannel: e.target.value })} /></Field>
        <Check label="Ask users for consent before the first sign-in" checked={f.require_consent} onChange={(v) => setF({ ...f, require_consent: v })} />
        <Field label="Resource indicator (RFC 8707)" hint="Tokens requested with resource set to this URI get it as their audience."><input type="url" value={f.resource_uri} onChange={(e) => setF({ ...f, resource_uri: e.target.value })} /></Field>
        <Field label="Authorization detail types (RFC 9396)" hint="Space separated; types declared under Tenant → General. Empty: no authorization_details."><input value={f.detail_types} onChange={(e) => setF({ ...f, detail_types: e.target.value })} placeholder="payment_initiation" /></Field>
        <Check label="Require DPoP-bound tokens (RFC 9449)" checked={f.require_dpop} onChange={(v) => setF({ ...f, require_dpop: v })} />
        <Check label="Bind tokens to the client's TLS certificate (RFC 8705)" checked={f.cert_bound} onChange={(v) => setF({ ...f, cert_bound: v })} />
        <Check label="Require pushed authorization requests (RFC 9126)" checked={f.require_par} onChange={(v) => setF({ ...f, require_par: v })} />
        <Check label="Require signed request objects (RFC 9101, signed with a key below)" checked={f.require_signed_request_object} onChange={(v) => setF({ ...f, require_signed_request_object: v })} />
        <div className="grid2">
          <Field label="Client authentication" hint="Empty: the default for the app type.">
            <select value={f.auth_method} onChange={(e) => setF({ ...f, auth_method: e.target.value })}>
              <option value="">Default</option>
              {app.confidential ? (
                <>
                  <option value="client_secret_basic">client_secret_basic</option>
                  <option value="client_secret_post">client_secret_post</option>
                  <option value="private_key_jwt">private_key_jwt (signed assertion)</option>
                  <option value="tls_client_auth">tls_client_auth (CA-issued TLS certificate)</option>
                  <option value="self_signed_tls_client_auth">self_signed_tls_client_auth (registered TLS certificate)</option>
                </>
              ) : (
                <option value="none">none (public client)</option>
              )}
            </select>
          </Field>
          <Field label="Client public keys (JWK set)" hint={'For private_key_jwt: {"keys": [...]} of public ML-DSA keys ({"kty": "AKP", "alg": "ML-DSA-65", "pub": ..., "kid": ...}); RSA, EC and Ed25519 keys are refused. For self_signed_tls_client_auth: keys with the certificate in x5c.'}>
            <textarea rows={4} value={f.jwks} onChange={(e) => setF({ ...f, jwks: e.target.value })} spellCheck={false} />
          </Field>
        </div>
        {f.auth_method === "tls_client_auth" ? (
          <div className="grid2">
            <Field label="Certificate subject field" hint="The certificate must chain to a trusted CA and carry this value.">
              <select value={f.tls_subject} onChange={(e) => setF({ ...f, tls_subject: e.target.value })}>
                {TLS_SUBJECTS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
              </select>
            </Field>
            <Field label="Certificate subject"><input required value={f.tls_value} onChange={(e) => setF({ ...f, tls_value: e.target.value })} placeholder="CN=client,O=Example" /></Field>
          </div>
        ) : null}
        {jwksError ? <div className="alert error">{jwksError}</div> : null}
        <Field label="Restrict sign-in to organizations" hint="Only members of these organizations (or their sub-organizations) can sign in. Empty: anyone in the tenant.">
          <div className="stack" style={{ gap: 6 }}>
            <div className="chips">
              {f.allowed_orgs.map((o) => (
                <span key={o} className="badge accent">{orgs.data?.find((x) => x.id === o)?.name ?? o} <button type="button" className="btn link small" onClick={() => setF({ ...f, allowed_orgs: f.allowed_orgs.filter((x) => x !== o) })}>✕</button></span>
              ))}
            </div>
            <div className="row" style={{ flexWrap: "nowrap" }}>
              <OrgSelect value={addOrg} onChange={setAddOrg} allowNone noneLabel="Add an organization…" />
              <Button small disabled={!addOrg} onClick={() => { if (!f.allowed_orgs.includes(addOrg)) setF({ ...f, allowed_orgs: [...f.allowed_orgs, addOrg] }); setAddOrg(""); }}>Add</Button>
            </div>
          </div>
        </Field>
        <ErrorText error={a.error} />
        {saved ? <div className="alert success">Saved.</div> : null}
        <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save</Button></div>
      </form>
    </Card>
  );
}
