import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { ApiError, request, signIn } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "../components/Brand";
import { Alert, Button, Field, errMsg } from "../components/ui";
import { pub } from "../lib/routes";

type Lookup = { client_id: string; client_name: string; scopes: string[]; org_id?: string | null };

const SCOPE_TEXT: Record<string, string> = {
  openid: "Confirm who you are",
  profile: "Your name and profile details",
  email: "Your email address",
  phone: "Your phone number",
  offline_access: "Stay signed in on the device",
};

/** Device sign-in (RFC 8628): the user enters the code shown on a TV, CLI or similar device and approves it. */
export default function Device() {
  const [params] = useSearchParams();
  const b = branding();
  const [code, setCode] = useState(params.get("user_code") ?? "");
  const [found, setFound] = useState<Lookup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<"approved" | "denied" | null>(null);

  const call = async <T,>(path: string, body: unknown) => {
    try {
      return await request<T>("POST", path, body, { redirectOn401: false });
    } catch (e) {
      // Not signed in: sign in first, then come back with the code filled in.
      if (e instanceof ApiError && e.status === 401) {
        signIn(pub(`/ui/device?user_code=${encodeURIComponent(code)}`));
      }
      throw e;
    }
  };

  const look = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setFound(await call<Lookup>("/oauth/device/lookup", { user_code: code }));
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  // A code from the device's link or QR code: look it up straight away.
  useEffect(() => {
    if (params.get("user_code")) void look();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const decide = async (approve: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await call("/oauth/device/decide", { user_code: code, approve });
      setDone(approve ? "approved" : "denied");
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-wrap">
      <main className="auth-card">
        <div className="brand">
          <Logo b={b} size={48} alt={b.display_name ?? ""} />
          <h1>Sign in a device</h1>
          <div className="muted">Enter the code shown on your device.</div>
        </div>
        {error ? <Alert>{error}</Alert> : null}
        {done === "approved" ? (
          <Alert kind="success">Your device is signed in. You can return to it now.</Alert>
        ) : done === "denied" ? (
          <Alert kind="info">The request was denied. Nothing was signed in.</Alert>
        ) : found ? (
          <div className="stack">
            <p>
              <strong>{found.client_name}</strong> wants to sign in with your account and access:
            </p>
            <ul>
              {found.scopes.map((s) => (
                <li key={s}>{SCOPE_TEXT[s] ?? s}</li>
              ))}
            </ul>
            <p className="muted">Only approve if you started this sign-in yourself and the code matches your device.</p>
            <div className="row">
              <Button kind="primary" busy={busy} onClick={() => decide(true)}>Approve</Button>
              <Button busy={busy} onClick={() => decide(false)}>Deny</Button>
            </div>
          </div>
        ) : (
          <form onSubmit={look} className="stack">
            <Field label="Code">
              <input value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} placeholder="BCDF-GHJK" autoComplete="off" autoFocus required />
            </Field>
            <Button kind="primary" block type="submit" busy={busy}>Continue</Button>
          </form>
        )}
      </main>
    </div>
  );
}
