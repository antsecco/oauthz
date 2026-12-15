import { useMemo, useState } from "react";
import { Link, NavLink, Route, Routes, useNavigate, useParams } from "react-router";
import { api, enc, qs } from "../lib/api";
import { canCreateOrg, items, useMe } from "../lib/me";
import { AuditTable } from "../components/AuditTable";
import { Badge, Button, Card, Confirm, ErrorText, Field, Id, Loading, PageHead, Table, Time, useAction, useLoad } from "../components/ui";
import { BrandingEditor, FormModal, PolicyEditor, PrincipalPicker, slugify } from "./forms";
import { DirectApps, ProjectsPanel } from "./Apps";
import { IdpPanel, SaPanel, ScimPanel, TeamsPanel } from "./Access";
import { SetupLinksPanel } from "./SetupLinks";
import { DomainsPanel } from "./Tenant";
import { RolesPanel } from "./Roles";
import { ImpersonateButton } from "../components/Impersonation";

export interface Org {
  id: string;
  parent_id: string | null;
  slug: string;
  name: string;
  ancestors: string[];
  branding: any;
  policy: any;
  created_at: string;
  urls?: string[];
}

export function useOrgs() {
  return useLoad(() => api.list<Org>("/api/v1/orgs", "orgs"));
}

/** Orgs in tree order with their depth. */
function tree(orgs: Org[]): { org: Org; depth: number }[] {
  const byParent = new Map<string | null, Org[]>();
  const ids = new Set(orgs.map((o) => o.id));
  for (const o of orgs) {
    const p = o.parent_id && ids.has(o.parent_id) ? o.parent_id : null;
    byParent.set(p, [...(byParent.get(p) ?? []), o]);
  }
  const out: { org: Org; depth: number }[] = [];
  const walk = (p: string | null, depth: number) => {
    for (const o of (byParent.get(p) ?? []).toSorted((a, b) => a.name.localeCompare(b.name))) {
      out.push({ org: o, depth });
      walk(o.id, depth + 1);
    }
  };
  walk(null, 0);
  return out;
}

export function OrgSelect({ value, onChange, allowNone, noneLabel = "None (tenant level)" }: { value: string; onChange: (v: string) => void; allowNone?: boolean; noneLabel?: string }) {
  const orgs = useOrgs();
  const rows = useMemo(() => tree(orgs.data ?? []), [orgs.data]);
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} required={!allowNone}>
      {allowNone ? <option value="">{noneLabel}</option> : <option value="" disabled>Select an organization…</option>}
      {rows.map(({ org, depth }) => (
        <option key={org.id} value={org.id}>{"  ".repeat(depth)}{org.name}</option>
      ))}
    </select>
  );
}

export function CreateOrg({ parentId, topLevel, onCreated }: { parentId?: string; topLevel?: boolean; onCreated: (o: Org) => void }) {
  const { me, reload } = useMe();
  const [f, setF] = useState({ name: "", slug: "", parent_id: parentId ?? "", touched: false });
  if (!parentId && !canCreateOrg(me) && !(me.orgs ?? []).some((o) => o.admin)) return null;
  return (
    <FormModal label={parentId ? "New sub-organization" : "New organization"} title={parentId ? "New sub-organization" : "New organization"} submit={async () => {
      const o = await api.post<Org>("/api/v1/orgs", { name: f.name, slug: f.slug, parent_id: f.parent_id || undefined });
      reload();
      onCreated(o);
    }}>
      {() => (
        <>
          <Field label="Name"><input value={f.name} autoFocus required onChange={(e) => setF({ ...f, name: e.target.value, slug: f.touched ? f.slug : slugify(e.target.value) })} /></Field>
          <Field label="Slug" hint="Used in the organization's URL. Lowercase letters, digits and dashes."><input value={f.slug} required pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" onChange={(e) => setF({ ...f, slug: e.target.value, touched: true })} /></Field>
          {!parentId && !topLevel ? (
            <Field label="Parent organization">
              <OrgSelect value={f.parent_id} onChange={(v) => setF({ ...f, parent_id: v })} allowNone={canCreateOrg(me)} noneLabel="None (top level)" />
            </Field>
          ) : null}
        </>
      )}
    </FormModal>
  );
}

export function OrgList() {
  const orgs = useOrgs();
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const rows = useMemo(() => tree(orgs.data ?? []).filter(({ org }) => !q || `${org.name} ${org.slug}`.toLowerCase().includes(q.toLowerCase())), [orgs.data, q]);
  return (
    <>
      <PageHead title="Organizations" sub="Organizations can be nested; each has its own members, policy, branding and URLs." actions={<CreateOrg onCreated={(o) => nav(`/console/orgs/${enc(o.id)}`)} />} />
      <div className="filters"><Field label="Search"><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name or slug" /></Field></div>
      <ErrorText error={orgs.error} />
      <Card flush>
        <Table rows={orgs.data ? rows : undefined} rowKey={(r) => r.org.id} empty="No organizations yet." cols={[
          { h: "Name", c: ({ org, depth }) => <span style={{ paddingLeft: depth * 18 }}>{depth ? "↳ " : ""}<Link to={`/console/orgs/${enc(org.id)}`}>{org.name}</Link></span> },
          { h: "Slug", c: ({ org }) => <code>{org.slug}</code> },
          { h: "Policy", c: ({ org }) => <div className="chips">{org.policy?.mfa_required ? <Badge tone="accent">MFA</Badge> : null}{org.policy?.sso_required ? <Badge tone="accent">SSO</Badge> : null}{org.policy?.ip_allowlist?.length ? <Badge>IP</Badge> : null}</div> },
          { h: "Created", c: ({ org }) => <Time at={org.created_at} /> },
        ]} />
      </Card>
    </>
  );
}

export function OrgDetail() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const org = useLoad(() => api.get<Org>(`/api/v1/orgs/${enc(id)}`), [id]);
  const parent = useLoad(() => (org.data?.parent_id ? api.get<Org>(`/api/v1/orgs/${enc(org.data.parent_id)}`).catch(() => null) : Promise.resolve(null)), [org.data?.parent_id]);
  if (org.error) return <ErrorText error={org.error} />;
  if (!org.data) return <Loading />;
  const o = org.data;
  const base = `/console/orgs/${enc(id)}`;
  const groups: [string, [string, string][]][] = [
    ["General", [["", "Overview"], ["policy", "Access policy"], ["branding", "Branding"], ["domains", "Domains"]]],
    ["People", [["members", "Members"], ["teams", "Teams"], ["roles", "Roles"], ["service-accounts", "Service accounts"]]],
    ["Applications", [["projects", "Projects"], ["apps", "Applications"]]],
    ["Single sign-on", [["sso", "SSO"], ["scim", "SCIM"], ["setup-links", "Setup links"]]],
    ["Activity", [["audit", "Audit"]]],
  ];
  return (
    <>
      <PageHead
        crumbs={<><Link to="/console/orgs">Organizations</Link>{parent.data ? <> / <Link to={`/console/orgs/${enc(parent.data.id)}`}>{parent.data.name}</Link></> : null}</>}
        title={o.name}
        sub={<code>{o.slug}</code>}
        actions={<CreateOrg parentId={o.id} onCreated={(c) => nav(`/console/orgs/${enc(c.id)}`)} />}
      />
      <div className="subnav-layout">
        <nav className="subnav" aria-label="Organization">
          {groups.map(([title, links]) => (
            <div className="subnav-group" key={title}>
              <div className="section">{title}</div>
              {links.map(([p, l]) => <NavLink key={p} to={p ? `${base}/${p}` : base} end>{l}</NavLink>)}
            </div>
          ))}
        </nav>
        <div className="subnav-body">
      <Routes>
        <Route index element={<OrgOverview org={o} reload={org.reload} />} />
        <Route path="members" element={<Members orgId={o.id} />} />
        <Route path="roles" element={<RolesPanel orgId={o.id} />} />
        <Route path="teams" element={<TeamsPanel orgId={o.id} />} />
        <Route path="projects" element={<ProjectsPanel orgId={o.id} />} />
        <Route path="apps" element={<DirectApps orgId={o.id} />} />
        <Route path="service-accounts" element={<SaPanel orgId={o.id} />} />
        <Route path="policy" element={<OrgPolicy org={o} reload={org.reload} />} />
        <Route path="branding" element={<Card title="Branding"><BrandingEditor value={o.branding} onSave={async (branding) => { await api.patch(`/api/v1/orgs/${enc(o.id)}`, { branding }); org.reload(); }} /></Card>} />
        <Route path="domains" element={<DomainsPanel orgId={o.id} />} />
        <Route path="sso" element={<IdpPanel orgId={o.id} />} />
        <Route path="scim" element={<ScimPanel orgId={o.id} />} />
        <Route path="setup-links" element={<SetupLinksPanel orgId={o.id} />} />
        <Route path="audit" element={<AuditTable path="/api/v1/audit" fixed={{ org_id: o.id }} filters />} />
      </Routes>
        </div>
      </div>
    </>
  );
}

function OrgOverview({ org, reload }: { org: Org; reload: () => void }) {
  const nav = useNavigate();
  const [name, setName] = useState(org.name);
  const a = useAction();
  const children = useLoad(() => api.list<Org>("/api/v1/orgs" + qs({ parent_id: org.id }), "orgs"), [org.id]);
  return (
    <>
      <Card title="Details">
        <div className="kv">
          <div>ID</div><div><Id id={org.id} /></div>
          <div>URLs</div>
          <div className="stack" style={{ gap: 4 }}>
            {org.urls?.length ? org.urls.map((u) => <a key={u} href={u} target="_blank" rel="noreferrer"><code>{u}</code></a>) : <span className="muted">Inherits the parent's URL. Add a custom domain to give it its own.</span>}
          </div>
          <div>Created</div><div><Time at={org.created_at} /></div>
        </div>
      </Card>
      <Card title="Rename">
        <form className="row" onSubmit={async (e) => { e.preventDefault(); if (await a.run(() => api.patch(`/api/v1/orgs/${enc(org.id)}`, { name }))) reload(); }}>
          <input style={{ maxWidth: 360 }} value={name} onChange={(e) => setName(e.target.value)} required />
          <Button type="submit" kind="primary" busy={a.busy} disabled={name === org.name}>Save</Button>
        </form>
        <ErrorText error={a.error} />
      </Card>
      <Card title="Sub-organizations" flush>
        <Table rows={children.data} rowKey={(c) => c.id} empty="No sub-organizations." cols={[
          { h: "Name", c: (c) => <Link to={`/console/orgs/${enc(c.id)}`}>{c.name}</Link> },
          { h: "Slug", c: (c) => <code>{c.slug}</code> },
          { h: "Created", c: (c) => <Time at={c.created_at} /> },
        ]} />
      </Card>
      <Card title="Danger zone">
        <div className="row between">
          <span className="muted">Deleting removes this organization, its sub-organizations, projects, apps, teams and memberships.</span>
          <Confirm label="Delete organization" confirmText={org.slug} question={<>Delete <strong>{org.name}</strong> and everything in it? This cannot be undone.</>} onConfirm={async () => {
            await api.del(`/api/v1/orgs/${enc(org.id)}`);
            nav(org.parent_id ? `/console/orgs/${enc(org.parent_id)}` : "/console/orgs");
          }} />
        </div>
      </Card>
    </>
  );
}

function OrgPolicy({ org, reload }: { org: Org; reload: () => void }) {
  const idps = useLoad(() => api.get("/api/v1/idps" + qs({ org_id: org.id })).then((d) => items<any>(d, "idps")).catch(() => []), [org.id]);
  if (!idps.data) return <Loading />;
  return (
    <Card title="Access policy">
      <PolicyEditor value={org.policy} idps={idps.data} onSave={async (policy) => { await api.patch(`/api/v1/orgs/${enc(org.id)}`, { policy }); reload(); }} />
    </Card>
  );
}

const ROLES = ["member", "admin", "owner"];

function Members({ orgId }: { orgId: string }) {
  const { me } = useMe();
  const canImpersonate = !!me.permissions.impersonate;
  const m = useLoad(() => api.list<any>(`/api/v1/orgs/${enc(orgId)}/members`, "members"), [orgId]);
  const [pid, setPid] = useState("");
  const [role, setRole] = useState("member");
  const [edit, setEdit] = useState<{ id: string; roles: string[] } | null>(null);
  const a = useAction();
  return (
    <>
      <Card title="Members" flush actions={
        <FormModal label="Add member" title="Add member" submit={async () => {
          if (!pid) throw new Error("Choose a user, or paste a zid.");
          await api.post(`/api/v1/orgs/${enc(orgId)}/members`, { principal_id: pid, role });
          setPid("");
          m.reload();
        }}>
          {() => (
            <>
              <PrincipalPicker value={pid} onChange={setPid} />
              <Field label="Role"><select value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></Field>
            </>
          )}
        </FormModal>
      }>
        <Table rows={m.data} rowKey={(x) => x.principal_id} empty="No members yet." cols={[
          { h: "Principal", c: (x) => x.principal_type === "user" ? <Link to={`/console/users/${enc(x.principal_id)}`}><Id id={x.principal_id} /></Link> : <Link to={`/console/service-accounts/${enc(x.principal_id)}`}><Id id={x.principal_id} /></Link> },
          { h: "Type", c: (x) => <Badge>{x.principal_type}</Badge> },
          { h: "Roles", c: (x) => edit?.id === x.principal_id ? (
            <div className="chips">
              {ROLES.map((r) => (
                <label key={r} className="check"><input type="checkbox" checked={edit!.roles.includes(r)} onChange={(e) => setEdit({ ...edit!, roles: e.target.checked ? [...edit!.roles, r] : edit!.roles.filter((y) => y !== r) })} />{r}</label>
              ))}
            </div>
          ) : <div className="chips">{(x.roles as string[]).map((r) => <Badge key={r} tone={r === "owner" || r === "admin" ? "accent" : undefined}>{r}</Badge>)}</div> },
          { h: "Source", c: (x) => <span className="muted small">{x.source}</span> },
          { h: "Since", c: (x) => <Time at={x.created_at} /> },
          { h: "", cls: "right", c: (x) => edit?.id === x.principal_id ? (
            <div className="row end">
              <Button small onClick={() => setEdit(null)}>Cancel</Button>
              <Button small kind="primary" busy={a.busy} onClick={async () => {
                if (await a.run(() => api.put(`/api/v1/orgs/${enc(orgId)}/members/${enc(x.principal_id)}`, { roles: edit!.roles }))) { setEdit(null); m.reload(); }
              }}>Save</Button>
            </div>
          ) : (
            <div className="row end">
              {canImpersonate && x.principal_type === "user" ? <ImpersonateButton small userId={x.principal_id} name={x.principal_id} /> : null}
              <Button small onClick={() => setEdit({ id: x.principal_id, roles: x.roles })}>Roles</Button>
              <Confirm label="Remove" question="Remove this member? Their access through this organization ends immediately." onConfirm={async () => { await api.del(`/api/v1/orgs/${enc(orgId)}/members/${enc(x.principal_id)}`); m.reload(); }} />
            </div>
          ) },
        ]} />
      </Card>
      <ErrorText error={a.error ?? m.error} />
    </>
  );
}
