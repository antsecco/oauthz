import type { RouteObject } from "react-router";
import { Link, Navigate } from "react-router";
import { api } from "../lib/api";
import { items, useMe } from "../lib/me";
import { Shell, type NavItem } from "../components/Shell";
import { AuditTable } from "../components/AuditTable";
import { Card, Copy, ErrorText, PageHead, useLoad } from "../components/ui";
import { OrgDetail, OrgList } from "./Orgs";
import { AppDetail, DirectApps, ProjectDetail, ProjectList } from "./Apps";
import { UserDetail, UserList } from "./Users";
import { IdpList, SaDetail, SaList, ScimTokens, TeamDetail } from "./Access";
import { Actions, AuthzPlayground, Domains, Keys, Providers, SystemTenants, TenantSettings } from "./Tenant";
import { ImpersonationsPage, RolesPage } from "./Roles";
import { AnalyticsPage } from "./Analytics";

export function ConsoleShell() {
  const { me } = useMe();
  const p = me.permissions;
  const admin = p.tenant_admin;
  const sections: { title?: string; items: NavItem[] }[] = [
    { items: [{ to: "/console", label: "Overview", end: true }] },
    {
      title: "Directory",
      items: [
        { to: "/console/orgs", label: "Organizations" },
        ...(admin || p.impersonate_tenant ? [{ to: "/console/users", label: "Users" }] : []),
        { to: "/console/service-accounts", label: "Service accounts" },
      ],
    },
    { title: "Applications", items: [
      ...(admin ? [{ to: "/console/apps", label: "Tenant applications", end: true }] : []),
      { to: "/console/projects", label: "Projects & apps" },
    ] },
  ];
  if (admin) {
    sections.push({
      title: "Sign-in",
      items: [
        { to: "/console/settings", label: "Login & sessions" },
        { to: "/console/idps", label: "Identity providers" },
        { to: "/console/providers", label: "Email, SMS & CAPTCHA" },
        { to: "/console/domains", label: "Custom domains" },
        { to: "/console/keys", label: "Signing keys" },
      ],
    });
    sections.push({
      title: "Integrations",
      items: [
        { to: "/console/scim", label: "SCIM provisioning" },
        { to: "/console/actions", label: "Actions & webhooks" },
        { to: "/console/roles", label: "Roles" },
        { to: "/console/authz", label: "Permissions (ReBAC)" },
      ],
    });
  }
  if (p.audit || admin) {
    sections.push({ title: "Security", items: [{ to: "/console/audit", label: "Audit log" }, { to: "/console/analytics", label: "Sign-in analytics" }, { to: "/console/impersonations", label: "Impersonations" }] });
  }
  if (p.super_admin || p.platform_impersonate) sections.push({ title: "System", items: [{ to: "/console/system", label: "Tenants" }] });
  sections.push({ title: "You", items: [{ to: "/account", label: "My account" }] });
  return <Shell sections={sections} />;
}

function AdminOnly({ children }: { children: React.ReactNode }) {
  const { me } = useMe();
  return me.permissions.tenant_admin ? <>{children}</> : <Navigate to="/console" replace />;
}

export const consoleRoutes: RouteObject[] = [
  { index: true, element: <Overview /> },
  { path: "orgs", element: <OrgList /> },
  { path: "orgs/:id/*", element: <OrgDetail /> },
  { path: "projects", element: <ProjectList /> },
  { path: "projects/:id", element: <ProjectDetail /> },
  { path: "apps", element: <AdminOnly><DirectApps /></AdminOnly> },
  { path: "apps/:id", element: <AppDetail /> },
  { path: "users", element: <UserList /> },
  { path: "users/:id/*", element: <UserDetail /> },
  { path: "teams/:id", element: <TeamDetail /> },
  { path: "service-accounts", element: <SaList /> },
  { path: "service-accounts/:id", element: <SaDetail /> },
  { path: "idps", element: <AdminOnly><IdpList /></AdminOnly> },
  { path: "scim", element: <AdminOnly><ScimTokens /></AdminOnly> },
  { path: "settings", element: <AdminOnly><TenantSettings /></AdminOnly> },
  { path: "providers", element: <AdminOnly><Providers /></AdminOnly> },
  { path: "domains", element: <AdminOnly><Domains /></AdminOnly> },
  { path: "keys", element: <AdminOnly><Keys /></AdminOnly> },
  { path: "actions", element: <AdminOnly><Actions /></AdminOnly> },
  { path: "authz", element: <AdminOnly><AuthzPlayground /></AdminOnly> },
  { path: "roles", element: <AdminOnly><RolesPage /></AdminOnly> },
  { path: "impersonations", element: <ImpersonationsPage /> },
  { path: "audit", element: <AuditPage /> },
  { path: "analytics", element: <AnalyticsPage /> },
  { path: "system", element: <SystemTenants /> },
];

function Overview() {
  const { me } = useMe();
  const admin = me.permissions.tenant_admin;
  const t = useLoad(async () => {
    const [tenant, orgs, users, apps] = await Promise.all([
      admin ? api.get("/api/v1/tenant") : Promise.resolve(null),
      api.list("/api/v1/orgs", "orgs"),
      admin ? api.get("/api/v1/users?limit=1").then((d) => d?.total ?? items(d, "users").length) : Promise.resolve(null),
      api.list("/api/v1/apps", "apps").then((a) => a.length).catch(() => null),
    ]);
    return { tenant, orgs, users, apps };
  }, [admin]);
  const issuer: string = t.data?.tenant?.issuer ?? window.location.origin;
  return (
    <>
      <PageHead title={me.tenant?.name ?? "Console"} sub="Identity and access for your organization." />
      <ErrorText error={t.error} />
      <div className="grid2" style={{ marginBottom: 14 }}>
        <Card><div className="muted small">Organizations</div><div className="stat">{t.data?.orgs.length ?? "…"}</div><Link to="/console/orgs">Manage →</Link></Card>
        {admin ? <Card><div className="muted small">Users</div><div className="stat">{t.data?.users ?? "…"}</div><Link to="/console/users">Manage →</Link></Card> : null}
        <Card><div className="muted small">Applications</div><div className="stat">{t.data?.apps ?? "…"}</div><Link to="/console/projects">Manage →</Link></Card>
      </div>
      <Card title="OpenID Connect">
        <div className="kv">
          <div>Issuer</div>
          <div className="row"><code>{issuer}</code><Copy text={issuer} /></div>
          <div>Discovery</div>
          <div className="row"><a href={`${issuer}/.well-known/openid-configuration`} target="_blank" rel="noreferrer"><code>{issuer}/.well-known/openid-configuration</code></a></div>
          <div>JWKS</div>
          <div><code>{issuer}/oauth/jwks</code></div>
          <div>SCIM base URL</div>
          <div><code>{issuer}/scim/v2</code></div>
          <div>Tenant ID</div>
          <div><code>{me.tenant_id}</code></div>
        </div>
      </Card>
      {!admin && me.orgs?.length ? (
        <Card title="Your organizations">
          <ul style={{ margin: 0 }}>
            {me.orgs.filter((o) => o.admin).map((o) => <li key={o.id}><Link to={`/console/orgs/${encodeURIComponent(o.id)}`}>{o.name ?? o.id}</Link></li>)}
          </ul>
        </Card>
      ) : null}
    </>
  );
}

function AuditPage() {
  const { me } = useMe();
  const tenantWide = me.permissions.audit || me.permissions.tenant_admin;
  return (
    <>
      <PageHead title="Audit log" sub="Every change and security event, newest first. Events are immutable." />
      {tenantWide ? <AuditTable path="/api/v1/audit" filters /> : <p className="muted">Open an organization to see its audit log.</p>}
    </>
  );
}
