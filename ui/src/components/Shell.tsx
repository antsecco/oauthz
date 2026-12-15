import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { signOut } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "./Brand";
import { Icon, type IconName } from "./Icon";
import { displayName, useMe } from "../lib/me";

export interface NavItem {
  to: string;
  label: string;
  icon?: IconName;
  end?: boolean;
}

export interface NavSection {
  title?: string;
  items: NavItem[];
}

/** The signed-in layout: a grouped sidebar, the signed-in person at its foot, and the page. */
export function Shell({ sections, label = "Main" }: { sections: NavSection[]; label?: string }) {
  const { me } = useMe();
  const b = branding();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);
  const name = b.display_name || me.tenant?.name || "oauthz";
  const who = displayName(me.user) || (typeof me.principal === "string" ? me.principal : me.principal?.id) || "Service account";
  const email = me.user?.email && me.user.email !== who ? me.user.email : null;
  return (
    <div className="shell">
      <header className="topbar-mobile">
        <button className="btn small icon-btn" onClick={() => setOpen(!open)} aria-label="Menu" aria-expanded={open}><Icon name="menu" /></button>
        <strong>{name}</strong>
      </header>
      <nav className={`sidebar ${open ? "open" : ""}`} aria-label={label}>
        <div className="brand-row">
          <Logo b={b} size={28} />
          <span className="brand-name" title={name}>{name}</span>
        </div>
        <div className="nav-scroll">
          {sections.filter((s) => s.items.length).map((s, i) => (
            <div className="nav-group" key={s.title ?? i}>
              {s.title ? <div className="section">{s.title}</div> : null}
              {s.items.map((it) => (
                <NavLink key={it.to} to={it.to} end={it.end}>
                  {it.icon ? <Icon name={it.icon} /> : null}
                  <span>{it.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </div>
        <div className="me-card">
          {me.user ? (
            <NavLink to="/account" end className="me-id" title="My account">
              <Avatar who={who} />
              <MeText who={who} email={email} />
            </NavLink>
          ) : (
            <div className="me-id"><Avatar who={who} /><MeText who={who} email={email} /></div>
          )}
          {me.user && !me.impersonation ? (
            <NavLink to="/account/workspace" className="icon-link" aria-label="Workspace" title="Switch workspace"><Icon name="layers" /></NavLink>
          ) : null}
          <button type="button" className="icon-link" onClick={() => signOut()} aria-label="Sign out" title="Sign out"><Icon name="logout" /></button>
        </div>
      </nav>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}

function Avatar({ who }: { who: string }) {
  return <span className="avatar" aria-hidden="true">{initials(who)}</span>;
}

function MeText({ who, email }: { who: string; email: string | null }) {
  return (
    <span className="me-text">
      <span className="me-name">{who}</span>
      {email ? <span className="me-email">{email}</span> : null}
    </span>
  );
}

function initials(s: string): string {
  const words = s.replace(/@.*/, "").split(/[\s._-]+/).filter(Boolean);
  return ((words[0]?.[0] ?? "?") + (words[1]?.[0] ?? "")).toUpperCase();
}
