import type { RouteObject } from "react-router";
import { Link, Navigate } from "react-router";
import { api } from "../lib/api";
import { items, useMe } from "../lib/me";
import { Shell, type NavSection } from "../components/Shell";
import { AuditTable } from "../components/AuditTable";
import { Card, Copy, ErrorText, PageHead, useLoad } from "../components/ui";
import { OrgDetail, OrgList } from "./Orgs";
import { AppDetail, DirectApps, ProjectDetail, ProjectList } from "./Apps";
import { UserDetail, UserList } from "./Users";
import { IdpList, SaDetail, SaList, ScimTokens, TeamDetail } from "./Access";
import { Actions, AuthzPlayground, Domains, GeneralSettings, Keys, Providers, SystemTenants, TenantBranding, TenantSettings } from "./Tenant";
import { ImpersonationsPage, RolesPage } from "./Roles";
import { AnalyticsPage } from "./Analytics";

export function ConsoleShell() {
  const { me } = useMe();
  const p = me.permissions;
  const admin = p.tenant_admin;
  const only = <T,>(ok: unknown, list: T[]): T[] => (ok ? list : []);
  const sections: NavSection[] = [
    { items: [{ to: "/console", label: "Overview", icon: "home", end: true }] },
    {
      title: "Identity",
      items: [
        ...only(admin || p.impersonate_tenant, [{ to: "/console/users", label: "Users", icon: "users" as const }]),
        { to: "/console/orgs", label: "Organizations", icon: "building" },
        { to: "/console/service-accounts", label: "Service accounts", icon: "bot" },
      ],
    },
    {
      title: "Applications",
      items: [
        ...only(admin, [{ to: "/console/apps", label: "Applications", icon: "apps" as const, end: true }]),
        { to: "/console/projects", label: "Projects", icon: "folder" },
      ],
    },
    {
      title: "Authentication",
      items: only(admin, [
        { to: "/console/settings", label: "Sign-in & sessions", icon: "login" as const },
        { to: "/console/idps", label: "Identity providers", icon: "link" as const },
        { to: "/console/branding", label: "Branding", icon: "palette" as const },
        { to: "/console/providers", label: "Email, SMS & CAPTCHA", icon: "mail" as const },
      ]),
    },
    {
      title: "Access control",
      items: [
        ...only(admin, [{ to: "/console/roles", label: "Roles", icon: "shield" as const }, { to: "/console/authz", label: "Permissions (ReBAC)", icon: "lock" as const }]),
        ...only(p.audit || admin, [{ to: "/console/impersonations", label: "Impersonations", icon: "eye" as const }]),
      ],
    },
    {
      title: "Integrations",
      items: only(admin, [
        { to: "/console/scim", label: "SCIM provisioning", icon: "sync" as const },
        { to: "/console/actions", label: "Actions & webhooks", icon: "zap" as const },
      ]),
    },
    {
      title: "Monitoring",
      items: only(p.audit || admin, [
        { to: "/console/audit", label: "Audit log", icon: "list" as const },
        { to: "/console/analytics", label: "Sign-in analytics", icon: "chart" as const },
      ]),
    },
    {
      title: "Tenant",
      items: only(admin, [
        { to: "/console/general", label: "General", icon: "gear" as const },
        { to: "/console/domains", label: "Custom domains", icon: "globe" as const },
        { to: "/console/keys", label: "Signing keys", icon: "key" as const },
      ]),
    },
    { title: "Platform", items: only(p.super_admin || p.platform_impersonate, [{ to: "/console/system", label: "Tenants", icon: "server" as const }]) },
  ];
  return <Shell sections={sections} label="Console" />;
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
  { path: "general", element: <AdminOnly><GeneralSettings /></AdminOnly> },
  { path: "branding", element: <AdminOnly><TenantBranding /></AdminOnly> },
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
