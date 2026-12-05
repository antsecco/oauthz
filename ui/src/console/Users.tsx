import { useState } from "react";
import { Link, NavLink, Route, Routes, useNavigate, useParams, useSearchParams } from "react-router";
import { api, enc, qs } from "../lib/api";
import { displayName, items } from "../lib/me";
import { AuditTable } from "../components/AuditTable";
import { TokenTable } from "../account/Account";
import { Alert, Badge, Button, Card, Check, Confirm, ErrorText, Field, Id, JsonField, Loading, PageHead, Table, Time, useAction, useLoad } from "../components/ui";
import { FormModal, nul } from "./forms";
import { ImpersonateButton } from "../components/Impersonation";

const STATE_TONE: Record<string, "good" | "bad" | "warn" | undefined> = { active: "good", locked: "bad", disabled: "bad", pending: "warn" };
const PAGE = 50;

export function UserList() {
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const q = sp.get("q") ?? "";
  const offset = Number(sp.get("offset") ?? 0);
  const [term, setTerm] = useState(q);
  const u = useLoad(() => api.get("/api/v1/users" + qs({ q, limit: PAGE, offset })), [q, offset]);
  const total: number = u.data?.total ?? 0;
  const [f, setF] = useState({ email: "", username: "", given_name: "", family_name: "", password: "", email_verified: true });
  return (
    <>
      <PageHead title="Users" sub={u.data ? `${total} user${total === 1 ? "" : "s"}` : undefined} actions={
        <FormModal label="New user" title="New user" submit={async () => {
          const r = await api.post("/api/v1/users", {
            email: nul(f.email), username: nul(f.username), given_name: nul(f.given_name), family_name: nul(f.family_name),
            email_verified: f.email ? f.email_verified : false, password: f.password || undefined,
          });
          nav(`/console/users/${enc(r.id)}`);
        }}>
          {() => (
            <>
              <div className="grid2">
                <Field label="First name"><input value={f.given_name} onChange={(e) => setF({ ...f, given_name: e.target.value })} /></Field>
                <Field label="Last name"><input value={f.family_name} onChange={(e) => setF({ ...f, family_name: e.target.value })} /></Field>
              </div>
              <Field label="Email"><input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} autoFocus /></Field>
              {f.email ? <Check label="Email is verified" checked={f.email_verified} onChange={(v) => setF({ ...f, email_verified: v })} /> : null}
              <Field label="Username" hint="Optional when an email is given."><input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
              <Field label="Initial password" hint="Optional. Without one, the user signs in with an email code, passkey or SSO."><input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
            </>
          )}
        </FormModal>
      } />
      <form className="filters" onSubmit={(e) => { e.preventDefault(); setSp(term ? { q: term } : {}); }}>
        <Field label="Search"><input value={term} onChange={(e) => setTerm(e.target.value)} placeholder="Name, email or username" /></Field>
        <Button type="submit">Search</Button>
      </form>
      <ErrorText error={u.error} />
      <Card flush>
        <Table rows={u.data ? items<any>(u.data, "users") : undefined} rowKey={(x) => x.id} empty="No users found." cols={[
          { h: "Name", c: (x) => <Link to={`/console/users/${enc(x.id)}`}>{displayName(x) || x.id}</Link> },
          { h: "Email", c: (x) => <span>{x.email ?? "—"} {x.email && !x.email_verified ? <Badge tone="warn">unverified</Badge> : null}</span> },
          { h: "Username", c: (x) => x.username ?? <span className="muted">—</span> },
          { h: "State", c: (x) => <Badge tone={STATE_TONE[x.state]}>{x.state}</Badge> },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
        ]} />
      </Card>
      {total > PAGE ? (
        <div className="row" style={{ justifyContent: "center", marginTop: 12 }}>
          <Button disabled={offset === 0} onClick={() => setSp({ ...(q ? { q } : {}), offset: String(Math.max(0, offset - PAGE)) })}>← Previous</Button>
          <span className="muted small">{offset + 1}–{Math.min(total, offset + PAGE)} of {total}</span>
          <Button disabled={offset + PAGE >= total} onClick={() => setSp({ ...(q ? { q } : {}), offset: String(offset + PAGE) })}>Next →</Button>
        </div>
      ) : null}
    </>
  );
}

export function UserDetail() {
  const { id = "" } = useParams();
  const u = useLoad(() => api.get(`/api/v1/users/${enc(id)}`), [id]);
  if (u.error) return <ErrorText error={u.error} />;
  if (!u.data) return <Loading />;
  const x = u.data;
  const base = `/console/users/${enc(id)}`;
  return (
    <>
      <PageHead
        crumbs={<Link to="/console/users">Users</Link>}
        title={displayName(x) || x.id}
        sub={<span className="row"><Badge tone={STATE_TONE[x.state]}>{x.state}</Badge><Id id={x.id} /></span>}
        actions={<ImpersonateButton userId={x.id} name={displayName(x) || x.id} />}
      />
      <div className="tabs">
        {[["", "Profile"], ["security", "Security"], ["sessions", "Sessions"], ["access", "Access"], ["tokens", "Tokens"], ["activity", "Activity"]].map(([p, l]) => (
          <NavLink key={p} to={p ? `${base}/${p}` : base} end>{l}</NavLink>
        ))}
      </div>
      <Routes>
        <Route index element={<UserProfile user={x} reload={u.reload} />} />
        <Route path="security" element={<UserSecurity user={x} reload={u.reload} />} />
        <Route path="sessions" element={<UserSessions id={id} />} />
        <Route path="access" element={<UserAccess id={id} />} />
        <Route path="tokens" element={<UserTokens id={id} />} />
        <Route path="activity" element={<AuditTable path="/api/v1/audit" fixed={{ resource_id: id }} />} />
      </Routes>
    </>
  );
}

function UserProfile({ user, reload }: { user: any; reload: () => void }) {
  const nav = useNavigate();
  const [f, setF] = useState({
    email: user.email ?? "", email_verified: !!user.email_verified, phone: user.phone ?? "", phone_verified: !!user.phone_verified,
    username: user.username ?? "", display_name: user.display_name ?? "", given_name: user.given_name ?? "", family_name: user.family_name ?? "",
    locale: user.locale ?? "", picture: user.picture ?? "", metadata: user.metadata ?? {},
  });
  const a = useAction();
  const [saved, setSaved] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => { setSaved(false); setF({ ...f, [k]: e.target.value }); };
  return (
    <>
      <Card title="Profile">
        <form className="stack" onSubmit={async (e) => {
          e.preventDefault();
          const ok = await a.run(() => api.patch(`/api/v1/users/${enc(user.id)}`, {
            email: nul(f.email), email_verified: f.email_verified, phone: nul(f.phone), phone_verified: f.phone_verified, username: nul(f.username),
            display_name: nul(f.display_name), given_name: nul(f.given_name), family_name: nul(f.family_name), locale: nul(f.locale), picture: nul(f.picture), metadata: f.metadata,
          }));
          if (ok) { setSaved(true); reload(); }
        }}>
          <div className="grid2">
            <Field label="First name"><input value={f.given_name} onChange={set("given_name")} /></Field>
            <Field label="Last name"><input value={f.family_name} onChange={set("family_name")} /></Field>
            <Field label="Display name"><input value={f.display_name} onChange={set("display_name")} /></Field>
            <Field label="Username"><input value={f.username} onChange={set("username")} /></Field>
            <Field label="Email"><input type="email" value={f.email} onChange={set("email")} /></Field>
            <Field label="Phone" hint="E.164, e.g. +41791234567"><input value={f.phone} onChange={set("phone")} /></Field>
            <Field label="Locale"><input value={f.locale} onChange={set("locale")} /></Field>
            <Field label="Picture URL"><input value={f.picture} onChange={set("picture")} /></Field>
          </div>
          <div className="row">
            <Check label="Email verified" checked={f.email_verified} onChange={(v) => setF({ ...f, email_verified: v })} />
            <Check label="Phone verified" checked={f.phone_verified} onChange={(v) => setF({ ...f, phone_verified: v })} />
          </div>
          <JsonField label="Metadata" value={f.metadata} onChange={(metadata) => setF({ ...f, metadata })} hint="Custom attributes. Available to actions and in tokens through actions." />
          <ErrorText error={a.error} />
          {saved ? <Alert kind="success">Saved.</Alert> : null}
          <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save</Button></div>
        </form>
      </Card>
      <Card title="Danger zone">
        <div className="row between">
          <span className="muted">Deleting removes the user, their credentials, sessions, tokens and memberships.</span>
          <Confirm label="Delete user" confirmText={user.email ?? user.username ?? "delete"} question={<>Delete <strong>{displayName(user)}</strong>? This cannot be undone.</>} onConfirm={async () => { await api.del(`/api/v1/users/${enc(user.id)}`); nav("/console/users"); }} />
        </div>
      </Card>
    </>
  );
}

function UserSecurity({ user, reload }: { user: any; reload: () => void }) {
  const creds = useLoad(() => api.get(`/api/v1/users/${enc(user.id)}/credentials`).then((d) => items<any>(d, "credentials")), [user.id]);
  const ids = useLoad(() => api.get(`/api/v1/users/${enc(user.id)}/identities`).then((d) => items<any>(d, "identities")), [user.id]);
  const [pw, setPw] = useState({ password: "", end_sessions: true });
  return (
    <>
      <Card title="Account state">
        <div className="row">
          <Badge tone={STATE_TONE[user.state]}>{user.state}</Badge>
          <div className="spacer" />
          {user.state === "active" && user.email ? (
            <Confirm label="Send invitation" question={`Email ${user.email} a link (valid 7 days) to set their password? Earlier invitations stop working.`} onConfirm={async () => { await api.post(`/api/v1/users/${enc(user.id)}/invite`); }} />
          ) : null}
          {user.state === "locked" ? <Confirm kind="primary" label="Unlock" question="Unlock this account and reset its failed attempts?" onConfirm={async () => { await api.post(`/api/v1/users/${enc(user.id)}/unlock`); reload(); }} /> : null}
          {user.state !== "disabled" ? (
            <Confirm label="Disable" question="Disable this account? The user is signed out everywhere and cannot sign in." onConfirm={async () => { await api.put(`/api/v1/users/${enc(user.id)}/state`, { state: "disabled" }); reload(); }} />
          ) : (
            <Confirm kind="primary" label="Enable" question="Enable this account?" onConfirm={async () => { await api.put(`/api/v1/users/${enc(user.id)}/state`, { state: "active" }); reload(); }} />
          )}
        </div>
      </Card>
      <Card title="Credentials" flush actions={
        <>
          <FormModal small label="Set password" title="Set password" submit={async () => { await api.put(`/api/v1/users/${enc(user.id)}/password`, pw); setPw({ password: "", end_sessions: true }); creds.reload(); }}>
            {() => (
              <>
                <Field label="New password" hint="Must meet the tenant's password policy."><input type="password" autoComplete="new-password" required value={pw.password} onChange={(e) => setPw({ ...pw, password: e.target.value })} autoFocus /></Field>
                <Check label="Sign the user out everywhere" checked={pw.end_sessions} onChange={(v) => setPw({ ...pw, end_sessions: v })} />
              </>
            )}
          </FormModal>
          <Confirm label="Reset MFA" question="Remove every second factor (authenticator apps, passkeys, recovery codes)? The user will enroll again at the next sign-in if required." onConfirm={async () => { await api.del(`/api/v1/users/${enc(user.id)}/mfa`); creds.reload(); }} />
        </>
      }>
        <Table rows={creds.data} rowKey={(c) => c.id} empty="No credentials." cols={[
          { h: "Kind", c: (c) => <Badge>{c.kind}</Badge> },
          { h: "Name", c: (c) => c.name ?? "—" },
          { h: "Status", c: (c) => (c.confirmed ? <Badge tone="good">active</Badge> : <Badge tone="warn">pending</Badge>) },
          { h: "Last used", c: (c) => <Time at={c.last_used_at} /> },
          { h: "Added", c: (c) => <Time at={c.created_at} /> },
          { h: "", cls: "right", c: (c) => <Confirm label="Remove" question={`Remove this ${c.kind} credential?`} onConfirm={async () => { await api.del(`/api/v1/users/${enc(user.id)}/credentials/${enc(c.id)}`); creds.reload(); }} /> },
        ]} />
      </Card>
      <Card title="Linked identities" flush>
        <Table rows={ids.data} rowKey={(i) => i.idp_id ?? i.id} empty="No external identities." cols={[
          { h: "Provider", c: (i) => i.name ?? i.idp_id },
          { h: "Kind", c: (i) => <Badge>{i.kind}</Badge> },
          { h: "Subject", c: (i) => <code className="small">{i.subject ?? "—"}</code> },
          { h: "Linked", c: (i) => <Time at={i.linked_at ?? i.created_at} /> },
        ]} />
      </Card>
    </>
  );
}

function UserSessions({ id }: { id: string }) {
  const s = useLoad(() => api.get(`/api/v1/users/${enc(id)}/sessions`).then((d) => items<any>(d, "sessions")), [id]);
  return (
    <Card title="Sessions" flush actions={<Confirm label="End all sessions" question="Sign the user out everywhere? Apps with back-channel logout are notified." onConfirm={async () => { await api.del(`/api/v1/users/${enc(id)}/sessions`); s.reload(); }} />}>
      <Table rows={s.data} rowKey={(x) => x.id} empty="No active sessions." cols={[
        { h: "Device", c: (x) => (
          <div>
            <span className="small">{x.user_agent ?? "Unknown"}</span>
            {x.impersonated_by ? <div><Badge tone="bad">impersonation</Badge> <span className="small">by {x.impersonated_by.name || x.impersonated_by.email || x.impersonated_by.actor_id} — “{x.impersonated_by.reason}”</span></div> : null}
          </div>
        ) },
        { h: "IP", c: (x) => x.ip ?? "—" },
        { h: "Methods", c: (x) => <div className="chips">{[...new Set<string>((x.auth_events ?? []).map((e: any) => e.method))].map((m) => <Badge key={m}>{m}</Badge>)}</div> },
        { h: "Started", c: (x) => <Time at={x.created_at} /> },
        { h: "Last seen", c: (x) => <Time at={x.last_seen_at} /> },
        { h: "", cls: "right", c: (x) => <Confirm label="End" question="End this session?" onConfirm={async () => { await api.del(`/api/v1/users/${enc(id)}/sessions/${enc(x.id)}`); s.reload(); }} /> },
      ]} />
    </Card>
  );
}

function UserAccess({ id }: { id: string }) {
  const m = useLoad(() => api.get(`/api/v1/users/${enc(id)}/memberships`).then((d) => items<any>(d, "memberships")), [id]);
  const orgs = useLoad(() => api.list<any>("/api/v1/orgs", "orgs"));
  return (
    <Card title="Organization memberships" flush>
      <Table rows={m.data} rowKey={(x) => x.org_id} empty="Not a member of any organization." cols={[
        { h: "Organization", c: (x) => <Link to={`/console/orgs/${enc(x.org_id)}/members`}>{orgs.data?.find((o: any) => o.id === x.org_id)?.name ?? x.org_id}</Link> },
        { h: "Roles", c: (x) => <div className="chips">{(x.roles as string[]).map((r) => <Badge key={r}>{r}</Badge>)}</div> },
        { h: "Source", c: (x) => <span className="muted small">{x.source}</span> },
        { h: "Since", c: (x) => <Time at={x.created_at} /> },
      ]} />
    </Card>
  );
}

function UserTokens({ id }: { id: string }) {
  const t = useLoad(() => api.get(`/api/v1/users/${enc(id)}/tokens`).then((d) => items<any>(d, "tokens")), [id]);
  return (
    <Card title="Personal access tokens" flush>
      <TokenTable rows={t.data} onRevoke={async (tid) => { await api.del(`/api/v1/users/${enc(id)}/tokens/${enc(tid)}`); t.reload(); }} />
    </Card>
  );
}
