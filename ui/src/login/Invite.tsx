import { useState } from "react";
import { useSearchParams } from "react-router";
import { request } from "../lib/api";
import { branding } from "../lib/branding";
import { Logo } from "../components/Brand";
import { Alert, Button, Field, errMsg } from "../components/ui";
import { pub } from "../lib/routes";

/** Accepting an emailed invitation: the user chooses their password. */
export default function Invite() {
  const [params] = useSearchParams();
  const token = params.get("token") ?? "";
  const b = branding();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const r = await request<{ login?: string }>("POST", "/login/invitations/accept", { token, password }, { redirectOn401: false });
      setDone(r.login ?? "");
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
          <h1>{b.display_name || "Welcome"}</h1>
          <div className="muted">Set your password to finish setting up your account.</div>
        </div>
        {!token ? (
          <Alert>This invitation link is incomplete. Open the link from your email again.</Alert>
        ) : done !== null ? (
          <>
            <Alert kind="success">Your password is set{done ? <> for <strong>{done}</strong></> : null}. You can now sign in.</Alert>
            <Button kind="primary" block onClick={() => window.location.assign(pub("/ui/"))}>Sign in</Button>
          </>
        ) : (
          <form onSubmit={submit} className="stack">
            {error ? <Alert>{error}</Alert> : null}
            <Field label="New password">
              <input type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
            </Field>
            <Field label="Confirm password">
              <input type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </Field>
            <Button kind="primary" block type="submit" busy={busy}>Set password</Button>
          </form>
        )}
      </main>
    </div>
  );
}
