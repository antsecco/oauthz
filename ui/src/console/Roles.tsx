import { useState } from "react";
import { Link } from "react-router";
import { api, enc, qs } from "../lib/api";
import { items, useMe } from "../lib/me";
import { Alert, Badge, Button, Card, Check, Confirm, ErrorText, Field, Id, PageHead, Table, Time, useAction, useLoad } from "../components/ui";
import { FormModal, PrincipalPicker, slugify } from "./forms";

interface Permission {
  key: string;
  name: string;
  description: string;
}

interface Role {
  id: string;
  org_id: string | null;
  key: string;
  name: string;
  description: string | null;
  permissions: string[];
  created_at: string;
}

function usePermissions() {
  return useLoad(() => api.get<{ tenant: Permission[]; org: Permission[] }>("/api/v1/roles/permissions"));
}

function PermissionChecks({ catalog, value, onChange }: { catalog: Permission[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="stack" style={{ gap: 8 }}>
      {catalog.map((p) => (
        <div key={p.key}>
          <Check
            label={<span><strong>{p.name}</strong> <code className="small">{p.key}</code>{p.key === "impersonator" ? <> <Badge tone="bad">sensitive</Badge></> : null}</span>}
            checked={value.includes(p.key)}
            onChange={(on) => onChange(on ? [...value, p.key] : value.filter((x) => x !== p.key))}
          />
          <div className="muted small" style={{ marginLeft: 24 }}>{p.description}</div>
        </div>
      ))}
    </div>
  );
}

function RoleForm({ catalog, f, setF, creating }: { catalog: Permission[]; f: any; setF: (f: any) => void; creating: boolean }) {
  return (
    <>
      <Field label="Name"><input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value, ...(creating && !f.keyEdited ? { key: slugify(e.target.value) } : {}) })} autoFocus={creating} required /></Field>
      {creating ? <Field label="Key" hint="Lowercase letters, digits and dashes; unique in this scope."><input value={f.key} onChange={(e) => setF({ ...f, key: e.target.value, keyEdited: true })} pattern="[a-z0-9\-]+" required /></Field> : null}
      <Field label="Description"><input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      <Field label="Permissions" hint="Built-in roles this role imports. You can only grant permissions you hold yourself.">
        <PermissionChecks catalog={catalog} value={f.permissions} onChange={(permissions) => setF({ ...f, permissions })} />
      </Field>
    </>
  );
}

/** Custom roles of the tenant (no `orgId`) or of one org. */
export function RolesPanel({ orgId }: { orgId?: string }) {
  const cat = usePermissions();
  const r = useLoad(() => api.get("/api/v1/roles" + qs({ org_id: orgId })).then((d) => items<Role>(d, "roles").filter((x) => (orgId ? x.org_id === orgId : !x.org_id))), [orgId]);
  const [f, setF] = useState<any>({ name: "", key: "", description: "", permissions: [] });
  const [open, setOpen] = useState<string | null>(null);
  const catalog = (orgId ? cat.data?.org : cat.data?.tenant) ?? [];
  return (
    <>
      <Card
        title={orgId ? "Organization roles" : "Tenant roles"}
        flush
        actions={
          <FormModal label="New role" title="New role" submit={async () => {
            await api.post("/api/v1/roles", { org_id: orgId ?? null, key: f.key, name: f.name, description: f.description || null, permissions: f.permissions });
            setF({ name: "", key: "", description: "", permissions: [] });
            r.reload();
          }}>
            {() => <RoleForm catalog={catalog} f={f} setF={setF} creating />}
          </FormModal>
        }
      >
        <Table rows={r.data} rowKey={(x) => x.id} empty="No custom roles yet." cols={[
          { h: "Role", c: (x) => <div><strong>{x.name}</strong> <code className="small muted">{x.key}</code>{x.description ? <div className="muted small">{x.description}</div> : null}</div> },
          { h: "Permissions", c: (x) => <div className="chips">{x.permissions.map((p) => <Badge key={p} tone={p === "impersonator" ? "bad" : p === "admin" || p === "owner" ? "accent" : undefined}>{p}</Badge>)}</div> },
          { h: "Created", c: (x) => <Time at={x.created_at} /> },
          { h: "", cls: "right", c: (x) => <Button small onClick={() => setOpen(open === x.id ? null : x.id)}>{open === x.id ? "Close" : "Manage"}</Button> },
        ]} />
      </Card>
      <ErrorText error={r.error ?? cat.error} />
      {open && r.data?.find((x) => x.id === open) ? (
        <RoleDetail key={open} role={r.data.find((x) => x.id === open)!} catalog={catalog} onChange={r.reload} onDeleted={() => { setOpen(null); r.reload(); }} />
      ) : null}
    </>
  );
}

function RoleDetail({ role, catalog, onChange, onDeleted }: { role: Role; catalog: Permission[]; onChange: () => void; onDeleted: () => void }) {
  const d = useLoad(() => api.get(`/api/v1/roles/${enc(role.id)}`), [role.id]);
  const [f, setF] = useState<any>({ name: role.name, description: role.description ?? "", permissions: role.permissions });
  const [pid, setPid] = useState("");
  const a = useAction();
  return (
    <Card title={<>Role: {role.name}</>} actions={<Confirm label="Delete role" question="Delete this role? Everyone holding it loses its permissions immediately." onConfirm={async () => { await api.del(`/api/v1/roles/${enc(role.id)}`); onDeleted(); }} />}>
      <div className="grid2">
        <form className="stack" onSubmit={async (e) => {
          e.preventDefault();
          if (await a.run(() => api.patch(`/api/v1/roles/${enc(role.id)}`, { name: f.name, description: f.description || null, permissions: f.permissions }))) onChange();
        }}>
          <RoleForm catalog={catalog} f={f} setF={setF} creating={false} />
          <div className="row"><Button type="submit" kind="primary" busy={a.busy}>Save role</Button></div>
        </form>
        <div className="stack">
          <h3 style={{ margin: 0 }}>Assigned to</h3>
          <Table rows={d.data ? items<any>(d.data, "assignees") : undefined} rowKey={(x) => x.assignee_id} empty="Nobody yet." cols={[
            { h: "Who", c: (x) => x.assignee_type === "user" ? <Link to={`/console/users/${enc(x.assignee_id)}`}><Id id={x.assignee_id} /></Link> : x.assignee_type === "team" ? <Link to={`/console/teams/${enc(x.assignee_id)}`}><Id id={x.assignee_id} /></Link> : <Link to={`/console/service-accounts/${enc(x.assignee_id)}`}><Id id={x.assignee_id} /></Link> },
            { h: "Type", c: (x) => <Badge>{x.assignee_type}</Badge> },
            { h: "", cls: "right", c: (x) => <Confirm label="Remove" question="Remove this assignment?" onConfirm={async () => { await api.del(`/api/v1/roles/${enc(role.id)}/assignees/${enc(x.assignee_id)}`); d.reload(); }} /> },
          ]} />
          <form className="stack" onSubmit={async (e) => {
            e.preventDefault();
            if (!pid) return a.setError(new Error("Choose a user, or paste a user, service account or team zid."));
            if (await a.run(() => api.post(`/api/v1/roles/${enc(role.id)}/assignees`, { assignee_id: pid }))) { setPid(""); d.reload(); }
          }}>
            <PrincipalPicker value={pid} onChange={setPid} />
            <div className="row"><Button type="submit">Assign</Button></div>
          </form>
        </div>
      </div>
      <ErrorText error={a.error ?? d.error} />
    </Card>
  );
}

export function RolesPage() {
  return (
    <>
      <PageHead title="Roles" sub="Custom roles bundle built-in permissions — including impersonation — and can be assigned to users, service accounts and teams. Organization roles live on each organization's Roles tab." />
      <RolesPanel />
    </>
  );
}

/** Who impersonated whom, when and why; end running impersonations. */
export function ImpersonationsPage() {
  const { me } = useMe();
  const [active, setActive] = useState(false);
  const l = useLoad(() => api.get("/api/v1/impersonations" + qs({ active: active || undefined, limit: 100 })).then((d) => items<any>(d, "impersonations")), [active]);
  return (
    <>
      <PageHead title="Impersonations" sub="Every impersonation of a user of this tenant. Actions taken while impersonating appear in the audit log with the impersonator's id." />
      <div className="filters"><Check label="Only running" checked={active} onChange={setActive} /></div>
      <ErrorText error={l.error} />
      <Card flush>
        <Table rows={l.data} rowKey={(x) => x.id} empty="No impersonations." cols={[
          { h: "Impersonator", c: (x) => <div>{x.actor_name ?? x.actor_email ?? <Id id={x.actor_id} />}<div className="muted small">{x.actor_email} · {x.via}</div></div> },
          { h: "User", c: (x) => <Link to={`/console/users/${enc(x.target_user_id)}`}><Id id={x.target_user_id} /></Link> },
          { h: "Reason", c: (x) => <span className="small">{x.reason}</span> },
          { h: "Started", c: (x) => x.started_at ? <Time at={x.started_at} /> : <span className="muted small">not opened</span> },
          { h: "Status", c: (x) => x.ended_at ? <span className="small">ended ({x.end_reason})</span> : new Date(x.expires_at) < new Date() ? <span className="small">expired</span> : x.started_at ? <Badge tone="bad">running</Badge> : <Badge tone="warn">pending</Badge> },
          { h: "", cls: "right", c: (x) => !x.ended_at && new Date(x.expires_at) > new Date() && (me.permissions.tenant_admin || x.actor_id === me.user?.id) ? (
            <Confirm label="End" question="End this impersonation now? Its session and tokens stop working." onConfirm={async () => { await api.del(`/api/v1/impersonations/${enc(x.id)}`); l.reload(); }} />
          ) : null },
        ]} />
      </Card>
    </>
  );
}

/** Super admins: who holds the platform-wide impersonator role. */
export function PlatformImpersonators() {
  const l = useLoad(() => api.get("/api/v1/system/impersonators").then((d) => items<any>(d, "impersonators")));
  const [pid, setPid] = useState("");
  const a = useAction();
  return (
    <Card title="Platform support (impersonators)" flush actions={
      <FormModal label="Grant" title="Grant platform impersonation" submit={async () => {
        if (!pid) throw new Error("Choose a user of this tenant, or paste a zid.");
        await api.put(`/api/v1/system/impersonators/${enc(pid)}`);
        setPid("");
        l.reload();
      }}>
        {() => (
          <>
            <Alert kind="warning">Platform impersonators can act as any user of any tenant (except super admins). Super admins always can.</Alert>
            <PrincipalPicker value={pid} onChange={setPid} />
          </>
        )}
      </FormModal>
    }>
      <Table rows={l.data} rowKey={(x) => x.principal_id} empty="Only super admins." cols={[
        { h: "Principal", c: (x) => <Id id={x.principal_id} /> },
        { h: "Type", c: (x) => <Badge>{x.principal_type}</Badge> },
        { h: "", cls: "right", c: (x) => <Confirm label="Revoke" question="Revoke platform impersonation?" onConfirm={async () => { await a.run(() => api.del(`/api/v1/system/impersonators/${enc(x.principal_id)}`)); l.reload(); }} /> },
      ]} />
      <ErrorText error={a.error ?? l.error} />
    </Card>
  );
}
