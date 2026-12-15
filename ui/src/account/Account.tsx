import { useEffect, useState } from "react";
import type { RouteObject } from "react-router";
import QRCode from "qrcode";
import { api, enc } from "../lib/api";
import { canAdmin, canCreateOrg, displayName, items, useMe } from "../lib/me";
import { createPasskey, passkeysSupported } from "../lib/webauthn";
import { Shell } from "../components/Shell";
import { WorkspacePage } from "./Workspace";
import { AuditTable } from "../components/AuditTable";
import { Alert, Badge, Button, Card, Confirm, ErrorText, Field, Id, Modal, PageHead, SecretOnce, Table, Time, useAction, useLoad } from "../components/ui";

export function AccountShell() {
  const { me } = useMe();
  const user = !!me.user;
  const admin = canAdmin(me);
  return (
    <Shell
      sections={[
        {
          title: "Account",
          items: user
            ? [
                { to: "/account", label: "Profile", icon: "user", end: true },
                { to: "/account/security", label: "Security", icon: "shield" },
                { to: "/account/sessions", label: "Devices & sessions", icon: "monitor" },
                { to: "/account/apps", label: "Connected apps", icon: "apps" },
                { to: "/account/tokens", label: "Access tokens", icon: "key" },
                { to: "/account/activity", label: "Activity", icon: "list" },
              ]
            : [{ to: "/account", label: "Overview", icon: "home", end: true }],
        },
        ...(admin || canCreateOrg(me) ? [{
          title: "Administration",
          items: [admin ? { to: "/console", label: "Admin console", icon: "layers" as const } : { to: "/console/orgs", label: "Organizations", icon: "building" as const }],
        }] : []),
      ]}
    />
  );
}

export const accountRoutes: RouteObject[] = [
  { index: true, element: <Profile /> },
  { path: "workspace", element: <WorkspacePage /> },
  { path: "security", element: <Security /> },
  { path: "sessions", element: <Sessions /> },
  { path: "apps", element: <Apps /> },
  { path: "tokens", element: <Tokens /> },
  { path: "activity", element: <Activity /> },
];

// ---------------------------------------------------------------------------

function Profile() {
  const { me, reload } = useMe();
  const u = me.user;
  const [f, setF] = useState({ display_name: u?.display_name ?? "", given_name: u?.given_name ?? "", family_name: u?.family_name ?? "", locale: u?.locale ?? "", picture: u?.picture ?? "" });
  const a = useAction();
  const [saved, setSaved] = useState(false);
  if (!u) {
    return (
      <>
        <PageHead title="Service account" />
        <Card>
          <pre className="json">{JSON.stringify(me, null, 2)}</pre>
        </Card>
      </>
    );
  }
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setSaved(false);
    setF({ ...f, [k]: e.target.value });
  };
  const nul = (s: string) => (s.trim() ? s.trim() : null);
  return (
    <>
      <PageHead title={displayName(u) || "Profile"} sub={me.tenant?.name} />
      <Card title="Personal information">
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            const ok = await a.run(() => api.patch("/api/v1/me", { display_name: nul(f.display_name), given_name: nul(f.given_name), family_name: nul(f.family_name), locale: nul(f.locale), picture: nul(f.picture) }));
            if (ok) {
              setSaved(true);
              reload();
            }
          }}
        >
          <div className="grid2">
            <Field label="First name"><input value={f.given_name} onChange={set("given_name")} autoComplete="given-name" /></Field>
            <Field label="Last name"><input value={f.family_name} onChange={set("family_name")} autoComplete="family-name" /></Field>
            <Field label="Display name"><input value={f.display_name} onChange={set("display_name")} /></Field>
            <Field label="Language" hint="e.g. en, de-CH"><input value={f.locale} onChange={set("locale")} /></Field>
          </div>
          <Field label="Picture URL"><input type="url" value={f.picture} onChange={set("picture")} /></Field>
          <ErrorText error={a.error} />
          {saved ? <Alert kind="success">Saved.</Alert> : null}
          <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save</Button></div>
        </form>
      </Card>
      <Card title="Contact">
        <div className="kv">
          <div>User ID</div>
          <div><Id id={u.id} /></div>
          <div>Username</div>
          <div>{u.username ?? <span className="muted">—</span>}</div>
          <div>Email</div>
          <div className="row">
            {u.email ?? <span className="muted">—</span>}
            {u.email ? (u.email_verified ? <Badge tone="good">verified</Badge> : <VerifyButton channel="email" onDone={reload} />) : null}
          </div>
          <div>Phone</div>
          <div className="row">
            {u.phone ?? <span className="muted">—</span>}
            {u.phone ? (u.phone_verified ? <Badge tone="good">verified</Badge> : <VerifyButton channel="phone" onDone={reload} />) : null}
          </div>
          <div>Member since</div>
          <div><Time at={u.created_at} /></div>
        </div>
        <p className="muted small" style={{ margin: "14px 0 0" }}>To change your email address or phone number, contact your administrator.</p>
      </Card>
      {me.orgs?.length ? (
        <Card title="Organizations" flush>
          <Table rows={me.orgs} rowKey={(o) => o.id} cols={[
            { h: "Name", c: (o) => o.name ?? o.id },
            { h: "Roles", c: (o) => <div className="chips">{o.roles.map((r) => <Badge key={r}>{r}</Badge>)}</div> },
          ]} />
        </Card>
      ) : null}
    </>
  );
}

function VerifyButton({ channel, onDone }: { channel: "email" | "phone"; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const a = useAction();
  return (
    <>
      <Button small onClick={async () => {
        setOpen(true);
        const r = await a.run(() => api.post<{ challenge_id: string }>(`/api/v1/me/verify/${channel}`));
        if (r) setChallenge(r.challenge_id);
      }}>Verify</Button>
      {open ? (
        <Modal title={`Verify your ${channel}`} onClose={() => setOpen(false)}>
          <form className="stack" onSubmit={async (e) => {
            e.preventDefault();
            const ok = await a.run(() => api.post(`/api/v1/me/verify/${channel}/confirm`, { challenge_id: challenge, code: code.trim() }));
            if (ok !== undefined) {
              setOpen(false);
              onDone();
            }
          }}>
            <p className="muted">We sent a code to your {channel === "email" ? "email address" : "phone"}.</p>
            <Field label="Code"><input className="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} autoFocus required /></Field>
            <ErrorText error={a.error} />
            <div className="row end"><Button type="submit" kind="primary" busy={a.busy} disabled={!challenge}>Verify</Button></div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

// ---------------------------------------------------------------------------

interface Cred { id: string; kind: string; name: string | null; confirmed: boolean; last_used_at: string | null; created_at: string; remaining?: number }

function Security() {
  const { me, reload: reloadMe } = useMe();
  const creds = useLoad(() => api.get("/api/v1/me/credentials").then((d) => items<Cred>(d, "credentials")));
  const ids = useLoad(() => api.get("/api/v1/me/identities").then((d) => items<any>(d, "identities")));
  const [codes, setCodes] = useState<string[] | null>(null);
  const reload = () => {
    creds.reload();
    reloadMe();
  };
  const list = creds.data?.filter((c) => c.confirmed) ?? [];
  const totp = list.filter((c) => c.kind === "totp");
  const passkeys = list.filter((c) => c.kind === "passkey" || c.kind === "webauthn");
  const recovery = list.find((c) => c.kind === "recovery_codes" || c.kind === "recovery");
  const remove = (c: Cred) => (
    <Confirm label="Remove" question={`Remove ${c.name ?? c.kind}? You will no longer be able to sign in with it.`} onConfirm={async () => {
      await api.del(`/api/v1/me/credentials/${enc(c.id)}`);
      reload();
    }} />
  );
  return (
    <>
      <PageHead title="Security" sub="Manage how you sign in." />
      <ErrorText error={creds.error} />
      {codes ? (
        <Modal title="Your new recovery codes" onClose={() => setCodes(null)}>
          <div className="stack">
            <Alert kind="warning">Each code works once. Store them somewhere safe. They will not be shown again.</Alert>
            <div className="codes">{codes.map((c) => <span key={c}>{c}</span>)}</div>
            <div className="row end">
              <Button onClick={() => navigator.clipboard?.writeText(codes.join("\n"))}>Copy</Button>
              <Button kind="primary" onClick={() => setCodes(null)}>Done</Button>
            </div>
          </div>
        </Modal>
      ) : null}

      <PasswordCard hasPassword={me.mfa?.password ?? true} />

      <Card title="Authenticator app" actions={<TotpSetup onDone={(rc) => { reload(); if (rc?.length) setCodes(rc); }} />}>
        {totp.length ? (
          <Table rows={totp} rowKey={(c) => c.id} cols={[
            { h: "Name", c: (c) => c.name ?? "Authenticator" },
            { h: "Added", c: (c) => <Time at={c.created_at} /> },
            { h: "Last used", c: (c) => <Time at={c.last_used_at} /> },
            { h: "", c: remove, cls: "right" },
          ]} />
        ) : <p className="muted" style={{ margin: 0 }}>Use an app such as 1Password, Google Authenticator or Authy to generate sign-in codes.</p>}
      </Card>

      <Card title="Passkeys" actions={passkeysSupported() ? <PasskeySetup onDone={(rc) => { reload(); if (rc?.length) setCodes(rc); }} /> : null}>
        {passkeys.length ? (
          <Table rows={passkeys} rowKey={(c) => c.id} cols={[
            { h: "Name", c: (c) => c.name ?? "Passkey" },
            { h: "Added", c: (c) => <Time at={c.created_at} /> },
            { h: "Last used", c: (c) => <Time at={c.last_used_at} /> },
            { h: "", c: remove, cls: "right" },
          ]} />
        ) : <p className="muted" style={{ margin: 0 }}>{passkeysSupported() ? "Sign in with your fingerprint, face or a security key instead of a password." : "This browser does not support passkeys."}</p>}
      </Card>

      <Card title="Recovery codes" actions={
        <Confirm kind="primary" label={recovery ? "Regenerate" : "Generate"} question={recovery ? "Your existing recovery codes will stop working." : "Generate a set of single-use recovery codes?"} onConfirm={async () => {
          const r = await api.post<{ recovery_codes: string[] }>("/api/v1/me/recovery-codes");
          setCodes(r.recovery_codes);
          reload();
        }} />
      }>
        <p className="muted" style={{ margin: 0 }}>
          {recovery ? <>You have <strong>{recovery.remaining ?? "some"}</strong> unused recovery codes.</> : "Recovery codes let you sign in if you lose your second factor."}
        </p>
      </Card>

      <Card title="Linked sign-in providers" flush>
        <Table rows={ids.data} rowKey={(i) => i.idp_id} empty="No external accounts are linked." cols={[
          { h: "Provider", c: (i) => i.name },
          { h: "Type", c: (i) => <Badge>{i.kind}</Badge> },
          { h: "Linked", c: (i) => <Time at={i.linked_at} /> },
          { h: "", cls: "right", c: (i) => <Confirm label="Unlink" question={`Unlink ${i.name}? You will not be able to sign in with it any more.`} onConfirm={async () => { await api.del(`/api/v1/me/identities/${enc(i.idp_id)}`); ids.reload(); }} /> },
        ]} />
      </Card>
    </>
  );
}

function PasswordCard({ hasPassword }: { hasPassword: boolean }) {
  const [f, setF] = useState({ current: "", next: "", confirm: "" });
  const a = useAction();
  const [done, setDone] = useState(false);
  return (
    <Card title="Password">
      <form className="stack" onSubmit={async (e) => {
        e.preventDefault();
        setDone(false);
        if (f.next !== f.confirm) return a.setError(new Error("The passwords do not match."));
        const ok = await a.run(() => api.put("/api/v1/me/password", { current_password: hasPassword ? f.current : undefined, new_password: f.next }));
        if (ok !== undefined) {
          setDone(true);
          setF({ current: "", next: "", confirm: "" });
        }
      }}>
        <div className="grid2">
          {hasPassword ? <Field label="Current password"><input type="password" autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} required /></Field> : null}
          <Field label={hasPassword ? "New password" : "Set a password"} hint="At least 12 characters."><input type="password" autoComplete="new-password" minLength={12} value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} required /></Field>
          <Field label="Confirm"><input type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} required /></Field>
        </div>
        <ErrorText error={a.error} />
        {done ? <Alert kind="success">Password changed.</Alert> : null}
        <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>{hasPassword ? "Change password" : "Set password"}</Button></div>
      </form>
    </Card>
  );
}

function TotpSetup({ onDone }: { onDone: (codes?: string[]) => void }) {
  const [open, setOpen] = useState(false);
  const [enroll, setEnroll] = useState<{ id: string; secret: string; uri: string } | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [name, setName] = useState("Authenticator");
  const a = useAction();
  useEffect(() => {
    if (enroll) void QRCode.toDataURL(enroll.uri, { margin: 1, width: 200 }).then(setQr);
  }, [enroll]);
  const close = () => {
    setOpen(false);
    setEnroll(null);
    setQr(null);
    setCode("");
  };
  return (
    <>
      <Button small kind="primary" onClick={() => setOpen(true)}>Add</Button>
      {open ? (
        <Modal title="Add an authenticator app" onClose={close}>
          {!enroll ? (
            <form className="stack" onSubmit={async (e) => {
              e.preventDefault();
              const r = await a.run(() => api.post("/api/v1/me/totp", { name }));
              if (r) setEnroll(r);
            }}>
              <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
              <ErrorText error={a.error} />
              <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Continue</Button></div>
            </form>
          ) : (
            <form className="stack" onSubmit={async (e) => {
              e.preventDefault();
              const r = await a.run(() => api.post<{ recovery_codes?: string[] }>(`/api/v1/me/totp/${enc(enroll.id)}/confirm`, { code: code.replace(/\s/g, "") }));
              if (r) {
                close();
                onDone(r.recovery_codes);
              }
            }}>
              <p className="muted">Scan the code with your authenticator app, then enter the 6-digit code it shows.</p>
              <div className="qr">{qr ? <img src={qr} width={200} height={200} alt="QR code" /> : null}</div>
              <details><summary className="small muted">Enter the key manually</summary><div className="secret" style={{ marginTop: 6 }}>{enroll.secret}</div></details>
              <Field label="Code"><input className="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} autoFocus required /></Field>
              <ErrorText error={a.error} />
              <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Verify</Button></div>
            </form>
          )}
        </Modal>
      ) : null}
    </>
  );
}

function PasskeySetup({ onDone }: { onDone: (codes?: string[]) => void }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const a = useAction();
  return (
    <>
      <Button small kind="primary" onClick={() => setOpen(true)}>Add</Button>
      {open ? (
        <Modal title="Add a passkey" onClose={() => setOpen(false)}>
          <form className="stack" onSubmit={async (e) => {
            e.preventDefault();
            const r = await a.run(async () => {
              const start = await api.post<{ id: string; options: any }>("/api/v1/me/passkeys", { name: name || undefined });
              const credential = await createPasskey(start.options);
              return api.post<{ recovery_codes?: string[] }>(`/api/v1/me/passkeys/${enc(start.id)}`, { credential });
            });
            if (r) {
              setOpen(false);
              onDone(r.recovery_codes);
            }
          }}>
            <Field label="Name" hint="So you can recognize it later, e.g. “MacBook Touch ID”."><input value={name} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
            <ErrorText error={a.error} />
            <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Create passkey</Button></div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

// ---------------------------------------------------------------------------

function describeAgent(ua: string | null | undefined): string {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : ua.split(" ")[0];
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /iPhone|iPad|iOS/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

function Sessions() {
  const s = useLoad(() => api.get<{ sessions: any[]; current: string | null }>("/api/v1/me/sessions"));
  const d = useLoad(() => api.get("/api/v1/me/devices").then((r) => items<any>(r, "devices")));
  return (
    <>
      <PageHead title="Devices & sessions" sub="Where you're signed in." actions={
        <Confirm label="Sign out everywhere else" question="End every session except this one?" onConfirm={async () => { await api.del("/api/v1/me/sessions"); s.reload(); }} />
      } />
      <ErrorText error={s.error} />
      <Card flush>
        <Table rows={s.data?.sessions} rowKey={(x) => x.id} cols={[
          { h: "Device", c: (x) => <div><div>{describeAgent(x.user_agent)} {x.id === s.data?.current ? <Badge tone="accent">this device</Badge> : null}</div>{x.impersonated_by ? <div><Badge tone="bad">impersonation</Badge> <span className="small">by {x.impersonated_by.name || x.impersonated_by.email || x.impersonated_by.actor_id} — “{x.impersonated_by.reason}”</span></div> : null}<div className="muted small">{x.ip ?? ""}</div></div> },
          { h: "Methods", c: (x) => <div className="chips">{[...new Set<string>((x.auth_events ?? []).map((e: any) => e.method))].map((m) => <Badge key={m}>{m}</Badge>)}</div> },
          { h: "Signed in", c: (x) => <Time at={x.created_at} /> },
          { h: "Last active", c: (x) => <Time at={x.last_seen_at} /> },
          { h: "", cls: "right", c: (x) => x.id === s.data?.current ? null : <Confirm label="Sign out" question="End this session?" onConfirm={async () => { await api.del(`/api/v1/me/sessions/${enc(x.id)}`); s.reload(); }} /> },
        ]} />
      </Card>
      <h3 style={{ margin: "24px 0 4px" }}>Known devices</h3>
      <p className="muted small" style={{ marginTop: 0 }}>Browsers you have signed in from. A sign-in from any other browser counts as a new device. Remove any you don't recognise.</p>
      <ErrorText error={d.error} />
      <Card flush>
        <Table rows={d.data} rowKey={(x) => x.id} empty="No known devices yet." cols={[
          { h: "Device", c: (x) => <div><div>{describeAgent(x.user_agent)}</div><div className="muted small">{x.network ?? ""}</div></div> },
          { h: "First seen", c: (x) => <Time at={x.first_seen} /> },
          { h: "Last seen", c: (x) => <Time at={x.last_seen} /> },
          { h: "", cls: "right", c: (x) => <Confirm label="Remove" question="Forget this device? Its next sign-in counts as new." onConfirm={async () => { await api.del(`/api/v1/me/devices/${enc(x.id)}`); d.reload(); }} /> },
        ]} />
      </Card>
    </>
  );
}

function Apps() {
  const c = useLoad(() => api.get("/api/v1/me/consents").then((d) => items<any>(d, "consents")));
  return (
    <>
      <PageHead title="Connected apps" sub="Applications you have allowed to access your account." />
      <ErrorText error={c.error} />
      <Card flush>
        <Table rows={c.data} rowKey={(x) => x.app_id} empty="You haven't granted any app access." cols={[
          { h: "App", c: (x) => x.app_name },
          { h: "Access", c: (x) => <div className="chips">{(x.scopes as string[]).map((s) => <Badge key={s}>{s}</Badge>)}</div> },
          { h: "Granted", c: (x) => <Time at={x.granted_at} /> },
          { h: "", cls: "right", c: (x) => <Confirm label="Revoke" question={`Revoke ${x.app_name}'s access? It will be signed out and must ask again.`} onConfirm={async () => { await api.del(`/api/v1/me/consents/${enc(x.app_id)}`); c.reload(); }} /> },
        ]} />
      </Card>
    </>
  );
}

export function TokenTable({ rows, onRevoke }: { rows: any[] | undefined; onRevoke: (id: string) => Promise<void> }) {
  return (
    <Table rows={rows} rowKey={(t) => t.id} empty="No tokens." cols={[
      { h: "Name", c: (t) => t.name },
      { h: "Scopes", c: (t) => <div className="chips">{(t.scopes ?? []).length ? t.scopes.map((s: string) => <Badge key={s}>{s}</Badge>) : <span className="muted">full access</span>}</div> },
      { h: "Status", c: (t) => (t.active ? <Badge tone="good">active</Badge> : t.revoked_at ? <Badge tone="bad">revoked</Badge> : <Badge tone="warn">expired</Badge>) },
      { h: "Expires", c: (t) => <Time at={t.expires_at} /> },
      { h: "Last used", c: (t) => <Time at={t.last_used_at} /> },
      { h: "", cls: "right", c: (t) => (t.active ? <Confirm label="Revoke" question={`Revoke “${t.name}”? Anything using it stops working immediately.`} onConfirm={() => onRevoke(t.id)} /> : null) },
    ]} />
  );
}

export function CreateTokenButton({ path, orgs, onCreated }: { path: string; orgs?: { id: string; name: string | null }[]; onCreated: () => void }) {
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ name: "", days: "90", org_id: "", scopes: "" });
  const [secret, setSecret] = useState<string | null>(null);
  const a = useAction();
  const close = () => {
    setOpen(false);
    setSecret(null);
    setF({ name: "", days: "90", org_id: "", scopes: "" });
  };
  return (
    <>
      <Button kind="primary" onClick={() => setOpen(true)}>New token</Button>
      {open ? (
        <Modal title="New access token" onClose={close}>
          {secret ? (
            <div className="stack">
              <SecretOnce label="token" value={secret} />
              <div className="row end"><Button kind="primary" onClick={close}>Done</Button></div>
            </div>
          ) : (
            <form className="stack" onSubmit={async (e) => {
              e.preventDefault();
              const r = await a.run(() => api.post<{ token: string }>(path, {
                name: f.name,
                expires_in_days: f.days ? Number(f.days) : undefined,
                org_id: f.org_id || undefined,
                scopes: f.scopes.split(/[\s,]+/).filter(Boolean),
              }));
              if (r) {
                setSecret(r.token);
                onCreated();
              }
            }}>
              <Field label="Name"><input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required autoFocus /></Field>
              <div className="grid2">
                <Field label="Expires in (days)" hint="1 to 365."><input type="number" min={1} max={365} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })} /></Field>
                {orgs?.length ? (
                  <Field label="Restrict to organization">
                    <select value={f.org_id} onChange={(e) => setF({ ...f, org_id: e.target.value })}>
                      <option value="">No restriction</option>
                      {orgs.map((o) => <option key={o.id} value={o.id}>{o.name ?? o.id}</option>)}
                    </select>
                  </Field>
                ) : null}
              </div>
              <Field label="Scopes" hint="read (read-only) or write. Leave empty for the owner's full access."><input value={f.scopes} onChange={(e) => setF({ ...f, scopes: e.target.value })} /></Field>
              <ErrorText error={a.error} />
              <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Create</Button></div>
            </form>
          )}
        </Modal>
      ) : null}
    </>
  );
}

function Tokens() {
  const { me } = useMe();
  const t = useLoad(() => api.get("/api/v1/me/tokens").then((d) => items<any>(d, "tokens")));
  return (
    <>
      <PageHead title="Personal access tokens" sub="Tokens act as you when calling the management API. Treat them like passwords." actions={
        <CreateTokenButton path="/api/v1/me/tokens" orgs={me.orgs} onCreated={t.reload} />
      } />
      <ErrorText error={t.error} />
      <Card flush>
        <TokenTable rows={t.data} onRevoke={async (id) => { await api.del(`/api/v1/me/tokens/${enc(id)}`); t.reload(); }} />
      </Card>
    </>
  );
}

function Activity() {
  return (
    <>
      <PageHead title="Activity" sub="Recent security events on your account." />
      <AuditTable path="/api/v1/me/audit" />
    </>
  );
}
