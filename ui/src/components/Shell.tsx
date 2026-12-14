import { type ReactNode, useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { signOut } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "./Brand";
import { displayName, useMe } from "../lib/me";

export interface NavItem {
  to: string;
  label: string;
  end?: boolean;
}

export function Shell({ sections, footer }: { sections: { title?: string; items: NavItem[] }[]; footer?: ReactNode }) {
  const { me } = useMe();
  const b = branding();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);
  return (
    <div className="shell">
      <div className="topbar-mobile">
        <button className="btn small" onClick={() => setOpen(!open)} aria-label="Menu">☰</button>
        <strong>{b.display_name || me.tenant?.name || "oauthz"}</strong>
      </div>
      <nav className={`sidebar ${open ? "open" : ""}`}>
        <div className="logo">
          <Logo b={b} size={26} />
          <span>{b.display_name || me.tenant?.name || "oauthz"}</span>
        </div>
        {me.user && !me.impersonation ? <NavLink to="/account/workspace">Workspace</NavLink> : null}
        {sections.map((s, i) => (
          <div key={i}>
            {s.title ? <div className="section">{s.title}</div> : null}
            {s.items.map((it) => (
              <NavLink key={it.to} to={it.to} end={it.end}>
                {it.label}
              </NavLink>
            ))}
          </div>
        ))}
        <div className="spacer" />
        {footer}
        <div className="section">Signed in</div>
        <div className="small" style={{ padding: "0 10px 6px", wordBreak: "break-all" }}>
          {displayName(me.user) || (typeof me.principal === "string" ? me.principal : me.principal?.id) || "service account"}
        </div>
        <button className="btn small" style={{ margin: "0 10px" }} onClick={() => signOut()}>
          Sign out
        </button>
      </nav>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
