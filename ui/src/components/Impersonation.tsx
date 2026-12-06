import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, CSRF_HEADER, request } from "../lib/api";
import { suppressCustomCss } from "../lib/branding";
import { Alert, Button, ErrorText, Field, Modal, useAction, useLoad } from "./ui";
import type { Impersonation } from "../lib/me";
import { pub } from "../lib/routes";

function who(p: { name: string | null; email: string | null; id: string }): string {
  if (p.name && p.email) return `${p.name} (${p.email})`;
  return p.name || p.email || p.id;
}

function remaining(expiresAt: number, now: number): string {
  const s = Math.max(0, expiresAt - now);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mm = String(m).padStart(h ? 2 : 1, "0");
  return h ? `${h}:${mm}:${String(sec).padStart(2, "0")}` : `${mm}:${String(sec).padStart(2, "0")}`;
}

/** Ends the impersonation and returns to where it was started. */
export async function stopImpersonation() {
  try {
    const r = await api.del<{ redirect?: string }>("/api/v1/me/impersonation");
    window.location.assign(r?.redirect || pub("/ui/"));
  } catch {
    await restoreOwnSession();
  }
}

/** After an impersonation ended on its own: get the impersonator's session back. */
export async function restoreOwnSession() {
  await fetch(pub("/login/impersonate/restore"), { method: "POST", credentials: "same-origin", headers: { [CSRF_HEADER]: "1" } }).catch(() => undefined);
  window.location.assign(pub("/ui/"));
}

/** A tiled, rotated SVG watermark naming both people. */
function watermark(text: string): string {
  const esc = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  // Wide enough for long names; the text is rotated around the tile centre.
  const w = Math.max(520, Math.min(1400, text.length * 9 + 80));
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${Math.round(w * 0.42)}"><text x="50%" y="50%" text-anchor="middle" dominant-baseline="middle" transform="rotate(-18 ${w / 2} ${Math.round(w * 0.21)})" font-family="system-ui,sans-serif" font-size="15" font-weight="700" fill="rgba(200,30,30,0.13)">${esc}</text></svg>`;
  return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`;
}

/**
 * A banner across the top of every page and a watermark over the whole
 * screen while someone is impersonating. It cannot be dismissed; only
 * stopping the impersonation removes it.
 */
export function ImpersonationBanner({ imp }: { imp: Impersonation }) {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => window.clearInterval(t);
  }, []);
  const bannerRef = useRef<HTMLDivElement>(null);
  const markRef = useRef<HTMLDivElement>(null);
  // Inline !important styles win over any stylesheet, so nothing on the
  // page can hide, shrink or move the banner and watermark.
  useLayoutEffect(() => {
    const pin = (el: HTMLElement | null, props: Record<string, string>) => {
      if (!el) return;
      for (const [k, v] of Object.entries(props)) el.style.setProperty(k, v, "important");
    };
    const common = { position: "fixed", visibility: "visible", opacity: "1", transform: "none", filter: "none", "clip-path": "none", "pointer-events": "auto" };
    pin(bannerRef.current, { ...common, display: "flex", top: "0", left: "0", right: "0", "z-index": "2147483647" });
    pin(markRef.current, { ...common, display: "block", inset: "0", "z-index": "2147483646", "pointer-events": "none" });
  });
  useEffect(() => {
    suppressCustomCss(true);
    document.body.classList.add("impersonating");
    const title = document.title;
    document.title = `[Impersonating ${imp.target.name || imp.target.email || ""}] ${title}`;
    return () => {
      suppressCustomCss(false);
      document.body.classList.remove("impersonating");
      document.title = title;
    };
  }, [imp]);
  useEffect(() => {
    if (now >= imp.expires_at) void restoreOwnSession();
  }, [now, imp.expires_at]);
  const actor = who(imp.actor);
  const target = who(imp.target);
  const bg = useMemo(() => watermark(`IMPERSONATION · ${actor} as ${target}`), [actor, target]);
  const scope = imp.via === "platform" ? "platform support" : imp.via === "org" ? "organization impersonator" : "tenant impersonator";
  return (
    <>
      <div ref={markRef} className="imp-watermark" style={{ backgroundImage: bg }} aria-hidden="true" />
      <div ref={bannerRef} className="imp-banner" role="alert" aria-live="polite">
        <span className="imp-icon" aria-hidden="true">⚠</span>
        <div className="imp-text">
          <strong>{actor}</strong> is impersonating <strong>{target}</strong>
          <span className="imp-meta">
            {" "}· {scope} · reason: “{imp.reason}” · ends in {remaining(imp.expires_at, now)} · everything you do is recorded under your name
          </span>
        </div>
        <button
          className="imp-stop"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            void stopImpersonation();
          }}
        >
          {busy ? "Stopping…" : "Stop impersonating"}
        </button>
      </div>
    </>
  );
}

/** For pages outside the signed-in shell (the hosted login and consent). */
export function ImpersonationBannerLoader() {
  const [imp, setImp] = useState<Impersonation | null>(null);
  useEffect(() => {
    request<{ impersonation: Impersonation | null }>("GET", "/login/impersonation", undefined, { redirectOn401: false })
      .then((r) => setImp(r?.impersonation ?? null))
      .catch(() => setImp(null));
  }, []);
  return imp ? <ImpersonationBanner imp={imp} /> : null;
}

const DURATIONS = [15, 30, 60, 120, 240];

/** The reason/duration dialog shared by the tenant and platform flows. */
function StartDialog({ title, who: target, onClose, start, extra }: {
  title: string;
  who: ReactNode;
  onClose: () => void;
  start: (reason: string, minutes: number) => Promise<{ url: string }>;
  extra?: ReactNode;
}) {
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(30);
  const a = useAction();
  return (
    <Modal title={title} onClose={onClose}>
      <form
        className="stack"
        onSubmit={async (e) => {
          e.preventDefault();
          const r = await a.run(() => start(reason, minutes));
          if (r?.url) window.location.assign(r.url);
        }}
      >
        <Alert kind="warning">
          You will act as {target}. A banner and watermark stay on screen, the user can see the session, and every action is recorded in the
          audit log under your name. Passwords, MFA, tokens and consent cannot be changed while impersonating.
        </Alert>
        {extra}
        <Field label="Reason" hint="Required. Shown to the user and kept in the audit log, e.g. a ticket number.">
          <textarea value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} maxLength={500} rows={3} autoFocus />
        </Field>
        <Field label="Ends after">
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {DURATIONS.map((m) => <option key={m} value={m}>{m < 60 ? `${m} minutes` : `${m / 60} hour${m === 60 ? "" : "s"}`}</option>)}
          </select>
        </Field>
        <ErrorText error={a.error} />
        <div className="row end">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" kind="danger solid" busy={a.busy} disabled={reason.trim().length < 3}>Start impersonating</Button>
        </div>
      </form>
    </Modal>
  );
}

/**
 * "Impersonate" for a user of this tenant. Shown only when the server says
 * the caller may impersonate this user; otherwise explains why not.
 */
export function ImpersonateButton({ userId, name, small }: { userId: string; name: string; small?: boolean }) {
  const [open, setOpen] = useState(false);
  const c = useLoad(() => request<{ allowed: boolean; reason?: string }>("GET", `/api/v1/users/${encodeURIComponent(userId)}/impersonation`), [userId]);
  if (!c.data) return null;
  if (!c.data.allowed) return small ? null : <span className="muted small" title={c.data.reason}>Cannot impersonate</span>;
  return (
    <>
      <Button kind="danger" small={small} onClick={() => setOpen(true)}>Impersonate</Button>
      {open ? (
        <StartDialog
          title={`Impersonate ${name}`}
          who={<strong>{name}</strong>}
          onClose={() => setOpen(false)}
          start={(reason, minutes) =>
            api.post(`/api/v1/users/${encodeURIComponent(userId)}/impersonate`, { reason, minutes, return_to: window.location.pathname })
          }
        />
      ) : null}
    </>
  );
}

/** Super admins / platform support: impersonate a user of any tenant. */
export function PlatformImpersonateButton({ tenantId, tenantName }: { tenantId: string; tenantName: string }) {
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  return (
    <>
      <Button kind="danger" small onClick={() => setOpen(true)}>Impersonate a user…</Button>
      {open ? (
        <StartDialog
          title={`Impersonate a user of ${tenantName}`}
          who={<>a user of <strong>{tenantName}</strong></>}
          onClose={() => setOpen(false)}
          extra={
            <Field label="User" hint="Email address or user ID (zid:…:user:…).">
              <input value={email} onChange={(e) => setEmail(e.target.value)} required />
            </Field>
          }
          start={(reason, minutes) => {
            const v = email.trim();
            const subject = v.startsWith("zid:") ? { user_id: v } : { email: v };
            return api.post(`/api/v1/system/tenants/${encodeURIComponent(tenantId)}/impersonate`, { ...subject, reason, minutes, return_to: window.location.pathname });
          }}
        />
      ) : null}
    </>
  );
}
