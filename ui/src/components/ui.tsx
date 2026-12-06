import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../lib/api";

export function Spinner() {
  return <span className="spinner" aria-label="Loading" />;
}

export function Loading() {
  return (
    <div className="center">
      <Spinner />
    </div>
  );
}

export function Alert({ kind = "error", children }: { kind?: "error" | "info" | "success" | "warning"; children: ReactNode }) {
  if (!children) return null;
  return (
    <div className={`alert ${kind}`} role={kind === "error" ? "alert" : "status"}>
      {children}
    </div>
  );
}

export function ErrorText({ error }: { error: unknown }) {
  if (!error) return null;
  return <Alert>{errMsg(error)}</Alert>;
}

export function errMsg(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

export function Button({
  kind,
  small,
  block,
  busy,
  children,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { kind?: "primary" | "danger" | "danger solid" | "link"; small?: boolean; block?: boolean; busy?: boolean }) {
  const cls = ["btn", kind, small ? "small" : "", block ? "block" : "", rest.className ?? ""].filter(Boolean).join(" ");
  return (
    <button type="button" {...rest} className={cls} disabled={rest.disabled || busy}>
      {busy ? <Spinner /> : null}
      {children}
    </button>
  );
}

export function Field({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      {label}
      {children}
      {hint ? <span className="hint">{hint}</span> : null}
    </label>
  );
}

export function Check({ label, checked, onChange, disabled }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
  );
}

export function Badge({ tone, children }: { tone?: "good" | "bad" | "warn" | "accent"; children: ReactNode }) {
  return <span className={`badge ${tone ?? ""}`}>{children}</span>;
}

export function Card({ title, actions, children, flush }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className={`card ${flush ? "flush" : ""}`}>
      {title || actions ? (
        <div className="row between" style={flush ? { padding: "14px 16px 0" } : { marginBottom: 10 }}>
          {title ? <h2 style={{ margin: 0 }}>{title}</h2> : <span />}
          {actions ? <div className="row">{actions}</div> : null}
        </div>
      ) : null}
      {flush && (title || actions) ? <div style={{ height: 10 }} /> : null}
      {children}
    </section>
  );
}

export function PageHead({ title, sub, actions, crumbs }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; crumbs?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        {crumbs ? <div className="crumbs">{crumbs}</div> : null}
        <h1>{title}</h1>
        {sub ? <div className="muted">{sub}</div> : null}
      </div>
      {actions ? <div className="row">{actions}</div> : null}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Modal({ title, onClose, children, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  return (
    // The backdrop only closes on a click; Escape (above) and the Close button are the keyboard paths.
    <div className="modal-back" role="presentation" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      {/* A native <dialog> needs showModal(); this one is rendered open, so it keeps the ARIA role. */}
      {/* oxlint-disable-next-line jsx-a11y/prefer-tag-over-role */}
      <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal="true">
        <div className="row between" style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>{title}</h2>
          <Button kind="link" onClick={onClose} aria-label="Close">
            ✕
          </Button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function Copy({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <Button
      small
      onClick={async () => {
        await navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? "Copied" : label}
    </Button>
  );
}

/** A secret shown exactly once. */
export function SecretOnce({ label, value }: { label: string; value: string }) {
  return (
    <div className="stack">
      <Alert kind="warning">Copy the {label} now. It will not be shown again.</Alert>
      <div className="secret">
        <span style={{ flex: 1 }}>{value}</span>
        <Copy text={value} />
      </div>
    </div>
  );
}

export function Time({ at }: { at?: string | null }) {
  if (!at) return <span className="muted">—</span>;
  const d = new Date(at);
  return <span title={d.toISOString()}>{d.toLocaleString()}</span>;
}

export function Id({ id }: { id?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  const short = id.length > 28 ? `${id.slice(0, 12)}…${id.slice(-8)}` : id;
  return (
    <button type="button" className="id-copy" title={id} aria-label={`Copy ${id}`} onClick={() => navigator.clipboard?.writeText(id)}>
      <code>{short}</code>
    </button>
  );
}

/** Loads data; `reload` refetches. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<unknown>();
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const reload = useCallback(() => {
    const my = ++seq.current;
    setLoading(true);
    fn()
      .then((d) => {
        if (my === seq.current) {
          setData(d);
          setError(undefined);
        }
      })
      .catch((e) => my === seq.current && setError(e))
      .finally(() => my === seq.current && setLoading(false));
    // The caller names what `fn` depends on: `deps` is this hook's own dependency list.
    // oxlint-disable-next-line react-hooks/exhaustive-deps, react/use-memo
  }, deps);
  useEffect(reload, [reload]);
  return { data, error, loading, reload, setData };
}

/** Wraps an async action with busy / error state. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(undefined);
    try {
      return await fn();
    } catch (e) {
      setError(e);
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

export function Confirm({
  label,
  question,
  onConfirm,
  kind = "danger",
  small = true,
  confirmText,
}: {
  label: ReactNode;
  question: ReactNode;
  onConfirm: () => Promise<unknown> | void;
  kind?: "danger" | "primary";
  small?: boolean;
  confirmText?: string;
}) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const a = useAction();
  return (
    <>
      <Button kind={kind === "danger" ? "danger" : "primary"} small={small} onClick={() => setOpen(true)}>
        {label}
      </Button>
      {open ? (
        <Modal title="Are you sure?" onClose={() => setOpen(false)}>
          <div className="stack">
            <div>{question}</div>
            {confirmText ? (
              <Field label={<span>Type <code>{confirmText}</code> to confirm</span>}>
                <input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
              </Field>
            ) : null}
            <ErrorText error={a.error} />
            <div className="row end">
              <Button onClick={() => setOpen(false)}>Cancel</Button>
              <Button
                kind={kind === "danger" ? "danger solid" : "primary"}
                busy={a.busy}
                disabled={!!confirmText && typed !== confirmText}
                onClick={async () => {
                  const ok = await a.run(async () => {
                    await onConfirm();
                    return true;
                  });
                  if (ok) setOpen(false);
                }}
              >
                Confirm
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}
    </>
  );
}

export function Table<T>({ rows, cols, empty, rowKey }: { rows: T[] | undefined; cols: { h: ReactNode; c: (r: T) => ReactNode; cls?: string }[]; empty?: ReactNode; rowKey: (r: T) => string }) {
  if (!rows) return <Loading />;
  if (rows.length === 0) return <Empty>{empty ?? "Nothing here yet."}</Empty>;
  return (
    <div style={{ overflowX: "auto" }}>
      <table>
        <thead>
          <tr>
            {cols.map((c, i) => (
              <th key={i} className={c.cls}>
                {c.h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={rowKey(r)}>
              {cols.map((c, i) => (
                <td key={i} className={c.cls}>
                  {c.c(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Edits a JSON value in a textarea. */
export function JsonField({ label, value, onChange, hint }: { label: string; value: unknown; onChange: (v: unknown) => void; hint?: ReactNode }) {
  const [text, setText] = useState(() => JSON.stringify(value ?? {}, null, 2));
  const [bad, setBad] = useState(false);
  return (
    <Field label={label} hint={bad ? <span className="danger-text">Invalid JSON</span> : hint}>
      <textarea
        value={text}
        rows={8}
        onChange={(e) => {
          setText(e.target.value);
          try {
            onChange(JSON.parse(e.target.value));
            setBad(false);
          } catch {
            setBad(true);
          }
        }}
      />
    </Field>
  );
}

export function lines(s: string): string[] {
  return s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
}
