import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { ApiError, reauthenticate, request, signIn } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "../components/Brand";
import { Alert, Button, errMsg } from "../components/ui";
import { pub } from "../lib/routes";

type Lookup = { client_id: string; client_name: string; scopes: string[]; org_id?: string | null; binding_message?: string | null };

const SCOPE_TEXT: Record<string, string> = {
  openid: "Confirm who you are",
  profile: "Your name and profile details",
  email: "Your email address",
  phone: "Your phone number",
  offline_access: "Stay signed in to the app",
};

/** Backchannel sign-in (OpenID CIBA): an app asked to sign this user in; they open the link they were sent and answer. */
export default function Ciba() {
  const [params] = useSearchParams();
  const b = branding();
  const id = params.get("request") ?? "";
  const [found, setFound] = useState<Lookup | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(id ? null : "This link is incomplete. Open the link you were sent again.");
  const [done, setDone] = useState<"approved" | "denied" | null>(null);
  // Refused for this session (another account, or a sign-in the org's policy
  // does not accept): a fresh sign-in may help, so offer one.
  const [refused, setRefused] = useState(false);
  const here = pub(`/ui/ciba?request=${encodeURIComponent(id)}`);

  const call = async <T,>(path: string, body: unknown) => {
    try {
      return await request<T>("POST", path, body, { redirectOn401: false });
    } catch (e) {
      // Not signed in: sign in first, then come back to the same request.
      if (e instanceof ApiError && e.status === 401) signIn(here);
      setRefused(e instanceof ApiError && e.status === 403);
      throw e;
    }
  };

  useEffect(() => {
    if (!id) return;
    setBusy(true);
    call<Lookup>("/oauth/ciba/lookup", { request: id })
      .then(setFound)
      .catch((err) => setError(errMsg(err)))
      .finally(() => setBusy(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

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
          <h1>Sign-in request</h1>
        </div>
        {error ? <Alert>{error}</Alert> : null}
        {refused && !done ? (
          // `prompt=login`: an ordinary sign-in would return with this same session.
          <Button block onClick={() => reauthenticate(here)}>Sign in again</Button>
        ) : null}
        {done === "approved" ? (
          <Alert kind="success">Approved. You can return to the app now.</Alert>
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
                <div className="muted">Check that the app shows:</div>
                <p className="binding-message"><strong>{found.binding_message}</strong></p>
              </div>
            ) : null}
            <p className="muted">Only approve if you are signing in to this app yourself right now.</p>
            <div className="row">
              <Button kind="primary" busy={busy} onClick={() => decide(true)}>Approve</Button>
              <Button busy={busy} onClick={() => decide(false)}>Deny</Button>
            </div>
          </div>
        ) : busy ? (
          <div className="muted">Loading…</div>
        ) : null}
      </main>
    </div>
  );
}
