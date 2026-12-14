import { useEffect, useState } from "react";
import { api, qs } from "../lib/api";
import { displayName, items, useMe } from "../lib/me";
import { Button, Check, ErrorText, Field, JsonField, lines, Modal, useAction } from "../components/ui";

/** Empty strings become null so the server falls back to the inherited value. */
export const nul = (s: string | null | undefined) => (s && s.trim() ? s.trim() : null);

const THEME_FIELDS: [string, string, string][] = [
  ["primary_color", "Primary color", "#1c1917"],
  ["background_color", "Background", "#f7f7f9"],
  ["text_color", "Text", "#16161a"],
  ["error_color", "Error", "#dc2626"],
  ["font_family", "Font family", "Inter, system-ui, sans-serif"],
  ["border_radius", "Corner radius", "10px"],
];

function ThemeFields({ theme, onChange }: { theme: any; onChange: (t: any) => void }) {
  return (
    <div className="grid2">
      {THEME_FIELDS.map(([k, label, ph]) => (
        <Field key={k} label={label}>
          <div className="row" style={{ flexWrap: "nowrap" }}>
            {k.endsWith("color") ? (
              <input type="color" style={{ width: 44, padding: 2, flex: "none" }} value={/^#[0-9a-f]{6}$/i.test(theme?.[k] ?? "") ? theme[k] : ph} onChange={(e) => onChange({ ...theme, [k]: e.target.value })} />
            ) : null}
            <input placeholder={`inherit (${ph})`} value={theme?.[k] ?? ""} onChange={(e) => onChange({ ...theme, [k]: nul(e.target.value) })} />
          </div>
        </Field>
      ))}
    </div>
  );
}

/** Edits a `Branding` value (tenant or org). Unset fields inherit. Only a
 * tenant has a custom login page (users are tenant-wide). */
export function BrandingEditor({ value, onSave, tenant = false }: { value: any; onSave: (b: any) => Promise<unknown>; tenant?: boolean }) {
  const [b, setB] = useState<any>(() => {
    const init = { theme: {}, texts: {}, templates: {}, ...value };
    if (!tenant) delete init.custom_login_url;
    return init;
  });
  const a = useAction();
  const [saved, setSaved] = useState(false);
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    setSaved(false);
    setB({ ...b, [k]: nul(e.target.value) });
  };
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      const r = await a.run(async () => { await onSave(b); return true; });
      if (r) setSaved(true);
    }}>
      <p className="muted small" style={{ margin: 0 }}>Leave a field empty to inherit it from the parent organization or the tenant.</p>
      <div className="grid2">
        <Field label="Display name"><input value={b.display_name ?? ""} onChange={set("display_name")} /></Field>
        <Field label="Support email"><input type="email" value={b.support_email ?? ""} onChange={set("support_email")} /></Field>
        <Field label="Logo URL"><input type="url" value={b.logo_url ?? ""} onChange={set("logo_url")} /></Field>
        <Field label="Logo URL (dark mode)"><input type="url" value={b.logo_dark_url ?? ""} onChange={set("logo_dark_url")} /></Field>
        <Field label="Logo link" hint="A full URL or a path on this site. Defaults to /."><input value={b.logo_link_url ?? ""} onChange={set("logo_link_url")} /></Field>
        <Field label="Favicon URL"><input type="url" value={b.favicon_url ?? ""} onChange={set("favicon_url")} /></Field>
        {tenant ? <Field label="Custom login page URL" hint="Sign-in is sent to this page, which drives the flow with the handle in its URL fragment."><input type="url" value={b.custom_login_url ?? ""} onChange={set("custom_login_url")} /></Field> : null}
        <Field label="Terms URL"><input type="url" value={b.terms_url ?? ""} onChange={set("terms_url")} /></Field>
        <Field label="Privacy URL"><input type="url" value={b.privacy_url ?? ""} onChange={set("privacy_url")} /></Field>
      </div>
      <Check label="Hide “Secured by oauthz”" checked={!!b.hide_powered_by} onChange={(v) => setB({ ...b, hide_powered_by: v || null })} />
      <h3 style={{ margin: "8px 0 0" }}>Theme</h3>
      <ThemeFields theme={b.theme} onChange={(theme) => setB({ ...b, theme })} />
      <details>
        <summary>Dark mode overrides</summary>
        <div style={{ marginTop: 10 }}>
          <ThemeFields theme={b.theme?.dark ?? {}} onChange={(dark) => setB({ ...b, theme: { ...b.theme, dark } })} />
        </div>
      </details>
      <Field label="Custom CSS" hint="Appended after the built-in stylesheet."><textarea rows={5} value={b.custom_css ?? ""} onChange={set("custom_css")} /></Field>
      <JsonField label="Text overrides" value={b.texts} onChange={(texts) => setB({ ...b, texts })} hint={<>Locale → key → text, e.g. <code>{`{"en": {"login.submit": "Continue"}}`}</code></>} />
      <ErrorText error={a.error} />
      {saved ? <div className="alert success">Saved.</div> : null}
      <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save branding</Button></div>
    </form>
  );
}

const METHODS = ["password", "passkey", "totp", "email_otp", "sms_otp", "recovery_code", "federated"];

/** Edits an org's `MembershipPolicy`. */
export function PolicyEditor({ value, idps, onSave }: { value: any; idps: { id: string; name: string }[]; onSave: (p: any) => Promise<unknown> }) {
  const [p, setP] = useState<any>(() => ({ ...value }));
  const [domains, setDomains] = useState<string>((value?.email_domains ?? []).join("\n"));
  const [ips, setIps] = useState<string>((value?.ip_allowlist ?? []).join("\n"));
  const a = useAction();
  const [saved, setSaved] = useState(false);
  const methods: string[] | null = p.allowed_methods ?? null;
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      const d = lines(domains);
      const i = lines(ips);
      const r = await a.run(async () => {
        await onSave({ ...p, email_domains: d.length ? d : null, ip_allowlist: i.length ? i : null });
        return true;
      });
      if (r) setSaved(true);
    }}>
      <p className="muted small" style={{ margin: 0 }}>Members must meet these requirements to use this organization (and its sub-organizations). The login flow asks for step-up when it can.</p>
      <Check label="Require multi-factor authentication" checked={!!p.mfa_required} onChange={(v) => setP({ ...p, mfa_required: v })} />
      <Check label="Require single sign-on" checked={!!p.sso_required} onChange={(v) => setP({ ...p, sso_required: v })} />
      {p.sso_required && idps.length ? (
        <Field label="Allowed identity providers" hint="None selected: any provider.">
          <div className="chips">
            {idps.map((i) => (
              <Check key={i.id} label={i.name} checked={(p.sso_idps ?? []).includes(i.id)} onChange={(v) => {
                const cur: string[] = p.sso_idps ?? [];
                const next = v ? [...cur, i.id] : cur.filter((x) => x !== i.id);
                setP({ ...p, sso_idps: next.length ? next : null });
              }} />
            ))}
          </div>
        </Field>
      ) : null}
      <Check label="Create memberships automatically on first SSO sign-in (JIT)" checked={!!p.jit_provisioning} onChange={(v) => setP({ ...p, jit_provisioning: v })} />
      <Field label="Maximum authentication age (seconds)" hint="Users re-authenticate if their sign-in is older. Empty: no limit.">
        <input type="number" min={60} value={p.max_auth_age_secs ?? ""} onChange={(e) => setP({ ...p, max_auth_age_secs: e.target.value ? Number(e.target.value) : null })} />
      </Field>
      <Field label="Allowed sign-in methods" hint="None selected: any method.">
        <div className="chips">
          {METHODS.map((m) => (
            <Check key={m} label={m} checked={!!methods?.includes(m)} onChange={(v) => {
              const cur = methods ?? [];
              const next = v ? [...cur, m] : cur.filter((x) => x !== m);
              setP({ ...p, allowed_methods: next.length ? next : null });
            }} />
          ))}
        </div>
      </Field>
      <div className="grid2">
        <Field label="Allowed email domains" hint="One per line. Empty: any."><textarea rows={3} value={domains} onChange={(e) => setDomains(e.target.value)} /></Field>
        <Field label="IP allowlist (CIDR)" hint="One per line. Empty: any."><textarea rows={3} value={ips} onChange={(e) => setIps(e.target.value)} /></Field>
      </div>
      <ErrorText error={a.error} />
      {saved ? <div className="alert success">Saved.</div> : null}
      <div className="row end"><Button type="submit" kind="primary" busy={a.busy}>Save policy</Button></div>
    </form>
  );
}

/** Picks a user (search, for tenant admins) or takes a raw principal zid. */
export function PrincipalPicker({ value, onChange }: { value: string; onChange: (zid: string) => void }) {
  const { me } = useMe();
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<any[]>([]);
  useEffect(() => {
    if (!me.permissions.tenant_admin || q.trim().length < 2 || q.startsWith("zid:")) {
      setHits([]);
      return;
    }
    const h = setTimeout(() => {
      api.get("/api/v1/users" + qs({ q, limit: 8 })).then((d) => setHits(items(d, "users"))).catch(() => setHits([]));
    }, 250);
    return () => clearTimeout(h);
  }, [q, me.permissions.tenant_admin]);
  return (
    <div className="stack" style={{ gap: 6 }}>
      <Field label="User or service account" hint={me.permissions.tenant_admin ? "Search by name or email, or paste a zid." : "Paste the principal's zid (zid:…)."}>
        <input value={value || q} onChange={(e) => { onChange(e.target.value.startsWith("zid:") ? e.target.value : ""); setQ(e.target.value); }} placeholder="jane@example.com or zid:…" />
      </Field>
      {hits.length && !value ? (
        <div className="card" style={{ padding: 4 }}>
          {hits.map((u) => (
            <button type="button" key={u.id} className="btn link block" style={{ justifyContent: "flex-start", padding: "6px 8px" }} onClick={() => { onChange(u.id); setQ(displayName(u)); setHits([]); }}>
              {displayName(u)} <span className="muted small">{u.email}</span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}

/** A modal form behind a button. `fields` renders inputs; `submit` returns true to close. */
export function FormModal({ label, title, children, submit, kind = "primary", small, wide }: {
  label: React.ReactNode;
  title: React.ReactNode;
  children: (close: () => void) => React.ReactNode;
  submit: () => Promise<unknown>;
  kind?: "primary" | "danger";
  small?: boolean;
  wide?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const a = useAction();
  const close = () => { setOpen(false); a.setError(undefined); };
  return (
    <>
      <Button kind={kind} small={small} onClick={() => setOpen(true)}>{label}</Button>
      {open ? (
        <Modal title={title} onClose={close} wide={wide}>
          <form className="stack" onSubmit={async (e) => {
            e.preventDefault();
            const ok = await a.run(async () => (await submit()) !== false);
            if (ok) close();
          }}>
            {children(close)}
            <ErrorText error={a.error} />
            <div className="row end">
              <Button onClick={close}>Cancel</Button>
              <Button type="submit" kind="primary" busy={a.busy}>Save</Button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function slugify(s: string): string {
  return s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
}
