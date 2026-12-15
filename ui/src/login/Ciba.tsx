import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { ApiError, request, signIn } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "../components/Brand";
import { Alert, Button, errMsg } from "../components/ui";
import { pub } from "../lib/routes";

type Lookup = { client_id: string; client_name: string; scopes: string[]; binding_message?: string | null; org_id?: string | null };

const SCOPE_TEXT: Record<string, string> = {
  openid: "Confirm who you are",
  profile: "Your name and profile details",
  email: "Your email address",
  phone: "Your phone number",
  offline_access: "Stay signed in",
};

/**
 * Backchannel sign-in (OpenID CIBA): an app asked to sign the user in from
 * elsewhere, and the user reached this page from the link they were sent.
 */
export default function Ciba() {
  const [params] = useSearchParams();
  const b = branding();
  const id = params.get("request") ?? "";
  const [found, setFound] = useState<Lookup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<"approved" | "denied" | null>(null);

  const call = async <T,>(path: string, body: unknown) => {
    try {
      return await request<T>("POST", path, body, { redirectOn401: false });
    } catch (e) {
      // Not signed in: sign in first, then come back to this request.
      if (e instanceof ApiError && e.status === 401) {
        signIn(pub(`/ui/ciba?request=${encodeURIComponent(id)}`));
      }
      throw e;
    }
  };

  useEffect(() => {
    if (!id) {
      setError("This link is incomplete. Open the link you were sent again.");
      return;
    }
    setBusy(true);
    call<Lookup>("/oauth/ciba/lookup", { request: id })
      .then(setFound)
      .catch((err) => setError(errMsg(err)))
      .finally(() => setBusy(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const decide = async (approve: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await call("/oauth/ciba/decide", { request: id, approve });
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
          <h1>Approve a sign-in</h1>
        </div>
        {error ? <Alert>{error}</Alert> : null}
        {done === "approved" ? (
          <Alert kind="success">Approved. You can return to the app that asked.</Alert>
        ) : done === "denied" ? (
          <Alert kind="info">The request was denied. Nothing was signed in.</Alert>
        ) : found ? (
          <div className="stack">
            <p>
              <strong>{found.client_name}</strong> asks to sign in with your account and access:
            </p>
            <ul>
              {found.scopes.map((s) => (
                <li key={s}>{SCOPE_TEXT[s] ?? s}</li>
              ))}
            </ul>
            {found.binding_message ? (
              <div className="stack">
                <span className="muted">It shows this message:</span>
                <strong data-testid="binding-message">{found.binding_message}</strong>
              </div>
            ) : null}
            <p className="muted">Only approve if you started this yourself and the message matches what the app shows you.</p>
            <div className="row">
              <Button kind="primary" busy={busy} onClick={() => decide(true)}>Approve</Button>
              <Button busy={busy} onClick={() => decide(false)}>Deny</Button>
            </div>
          </div>
        ) : null}
      </main>
    </div>
  );
}
