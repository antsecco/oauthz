import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import QRCode from "qrcode";
import { ApiError } from "../lib/api";
import { branding, t } from "../lib/branding";
import { Logo, Mark } from "../components/Brand";
import { getPasskey, passkeysSupported } from "../lib/webauthn";
import { Alert, Button, Field, Loading, Spinner } from "../components/ui";
import { pub } from "../lib/routes";

type Method = "password" | "passkey" | "email_otp" | "sms_otp" | "totp" | "recovery_code";
type Stage = "identify" | "step_up" | "enroll_totp" | "verify_email" | "consent" | "denied" | "complete";

interface Idp {
  id: string;
  kind: string;
  name: string;
  label: string;
}

interface Flow {
  id: string;
  kind: "authorize" | "local";
  client: { id: string; name: string } | null;
  org: { id: string; name: string } | null;
  stage: Stage;
  methods: Method[];
  idps: Idp[];
  reasons: unknown[];
  message: string | null;
  user: { display: string } | null;
  step_up: boolean;
  captcha: { provider: string; site_key: string } | null;
  registration: boolean;
  login_hint: string | null;
  attempts_remaining: number;
  otp_sent: boolean;
  scopes: string[] | null;
  /** RFC 9396 authorization details to consent to, with their type's description. */
  authorization_details: { type: string; description: string; detail: Record<string, unknown> }[] | null;
}

type StepResult =
  | { status: "continue"; flow: Flow & { extra?: any } }
  | { status: "complete"; redirect_to: string; extra?: any }
  | { status: "code_sent"; channel: string };

async function flowCall<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(pub(path), {
    method,
    credentials: "same-origin",
    headers: body === undefined ? { Accept: "application/json" } : { "Content-Type": "application/json", Accept: "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const code = typeof data.type === "string" ? data.type.split("/").pop() : (data.error ?? "error");
    throw new ApiError(res.status, code, data.detail ?? data.error_description ?? `Request failed (${res.status})`);
  }
  return data as T;
}

const SCOPE_TEXT: Record<string, string> = {
  openid: "Sign you in",
  profile: "See your name and profile picture",
  email: "See your email address",
  phone: "See your phone number",
  offline_access: "Stay signed in (refresh access while you are away)",
  "oauthz:api": "Manage your account and organizations on your behalf",
};

export default function Login() {
  const [params] = useSearchParams();
  const flowId = params.get("flow");
  const [flow, setFlow] = useState<Flow | null>(null);
  const [error, setError] = useState<string | null>(params.get("error"));
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<{ codes: string[]; next: string } | null>(null);
  const [fatal, setFatal] = useState<string | null>(null);
  const b = branding();

  const load = useCallback(async () => {
    if (!flowId) return;
    try {
      setFlow(await flowCall<Flow>("GET", `/login/flows/${encodeURIComponent(flowId)}`));
    } catch (e) {
      setFatal(e instanceof ApiError && (e.status === 404 || e.status === 403 || e.status === 410) ? t("login.expired", "This sign-in link has expired. Please start again from the application.") : (e as Error).message);
    }
  }, [flowId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handle = useCallback((r: StepResult) => {
    setError(null);
    if (r.status === "complete") {
      const rc = r.extra?.recovery_codes as string[] | undefined;
      if (rc?.length) {
        setCodes({ codes: rc, next: r.redirect_to });
      } else {
        window.location.assign(r.redirect_to);
      }
    } else if (r.status === "continue") {
      const rc = r.flow.extra?.recovery_codes as string[] | undefined;
      if (rc?.length) setCodes({ codes: rc, next: "" });
      setFlow(r.flow);
    }
  }, []);

  const step = useCallback(
    async (path: string, body: unknown = {}): Promise<StepResult | null> => {
      if (!flowId) return null;
      setBusy(true);
      setError(null);
      try {
        const r = await flowCall<StepResult>("POST", `/login/flows/${encodeURIComponent(flowId)}/${path}`, body);
        if (r.status !== "code_sent") handle(r);
        return r;
      } catch (e) {
        setError((e as Error).message);
        if (e instanceof ApiError && (e.code === "too_many_attempts" || e.status === 410)) await load();
        return null;
      } finally {
        setBusy(false);
      }
    },
    [flowId, handle, load],
  );

  const title = b.display_name || "Sign in";
  const shell = (body: React.ReactNode) => (
    <div className="auth-wrap">
      <main className="auth-card">
        <div className="brand">
          <Logo b={b} size={48} alt={b.display_name ?? ""} />
          <h1>{title}</h1>
          {flow?.client ? (
            <div className="muted">
              {t("login.continue_to", "to continue to")} <strong>{flow.client.name}</strong>
              {flow.org ? <> · {flow.org.name}</> : null}
            </div>
          ) : null}
        </div>
        {body}
        <footer className="auth-foot">
          <div className="row" style={{ justifyContent: "center" }}>
            {b.terms_url ? <a href={b.terms_url}>{t("login.terms", "Terms")}</a> : null}
            {b.privacy_url ? <a href={b.privacy_url}>{t("login.privacy", "Privacy")}</a> : null}
            {b.support_email ? <a href={`mailto:${b.support_email}`}>{t("login.help", "Help")}</a> : null}
          </div>
          {b.hide_powered_by ? null : <div className="powered-by"><Mark size={14} /> Secured by oauthz</div>}
        </footer>
      </main>
    </div>
  );

  if (!flowId) {
    return shell(
      <div className="stack">
        <p className="muted">{t("login.no_flow", "Start signing in from the application you want to use, or open your account.")}</p>
        <a className="btn primary block" href={pub("/login/start?return_to=") + encodeURIComponent(pub("/ui/account"))}>
          {t("login.to_account", "Sign in to your account")}
        </a>
      </div>,
    );
  }
  if (fatal) return shell(<Alert>{fatal}</Alert>);
  if (codes) return shell(<RecoveryCodes codes={codes.codes} onDone={() => (codes.next ? window.location.assign(codes.next) : setCodes(null))} />);
  if (!flow) return shell(<Loading />);

  const cancel = flow.kind === "authorize" ? (
    <div className="row" style={{ justifyContent: "center", marginTop: 12 }}>
      <Button kind="link" onClick={() => void step("cancel")}>
        {t("login.cancel", "Cancel and return to the application")}
      </Button>
    </div>
  ) : null;

  let body: React.ReactNode;
  switch (flow.stage) {
    case "identify":
      body = <Identify flow={flow} busy={busy} step={step} setError={setError} />;
      break;
    case "step_up":
      body = <StepUp flow={flow} busy={busy} step={step} setError={setError} setInfo={setInfo} />;
      break;
    case "enroll_totp":
      body = <EnrollTotp flow={flow} busy={busy} step={step} setError={setError} />;
      break;
    case "verify_email":
      body = <VerifyEmail busy={busy} step={step} otpSent={flow.otp_sent} setInfo={setInfo} />;
      break;
    case "consent":
      body = <Consent flow={flow} busy={busy} step={step} />;
      break;
    case "denied":
      body = <Alert>{flow.message ?? t("login.denied", "You cannot sign in here.")}</Alert>;
      break;
    case "complete":
      body = (
        <Button kind="primary" block busy={busy} onClick={() => void step("continue")}>
          {t("login.continue", "Continue")}
        </Button>
      );
      break;
  }

  return shell(
    <div className="stack">
      {info ? <Alert kind="info">{info}</Alert> : null}
      {error ? <Alert>{error}</Alert> : null}
      {body}
      {cancel}
    </div>,
  );
}

type StepFn = (path: string, body?: unknown) => Promise<StepResult | null>;

// ---------------------------------------------------------------------------
// CAPTCHA
// ---------------------------------------------------------------------------

const CAPTCHA_SCRIPTS: Record<string, string> = {
  recaptcha_v2: "https://www.google.com/recaptcha/api.js?render=explicit",
  recaptcha_v3: "https://www.google.com/recaptcha/api.js?render=",
  hcaptcha: "https://js.hcaptcha.com/1/api.js?render=explicit",
  turnstile: "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
};

function loadScript(src: string): Promise<void> {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) return resolve();
    const s = document.createElement("script");
    s.src = src;
    s.async = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("could not load the CAPTCHA"));
    document.head.appendChild(s);
  });
}

/** Renders the configured CAPTCHA; `get()` returns a fresh token. */
function useCaptcha(cfg: Flow["captcha"]) {
  const ref = useRef<HTMLDivElement>(null);
  const token = useRef<string | null>(null);
  const widget = useRef<any>(null);
  useEffect(() => {
    if (!cfg || !ref.current) return;
    const w = window as any;
    const src = cfg.provider === "recaptcha_v3" ? CAPTCHA_SCRIPTS.recaptcha_v3 + encodeURIComponent(cfg.site_key) : CAPTCHA_SCRIPTS[cfg.provider];
    if (!src) return;
    let cancelled = false;
    void loadScript(src).then(() => {
      const render = () => {
        if (cancelled || !ref.current) return;
        const cb = (tok: string) => (token.current = tok);
        if (cfg.provider === "recaptcha_v2" && w.grecaptcha?.render) widget.current = w.grecaptcha.render(ref.current, { sitekey: cfg.site_key, callback: cb });
        else if (cfg.provider === "hcaptcha" && w.hcaptcha?.render) widget.current = w.hcaptcha.render(ref.current, { sitekey: cfg.site_key, callback: cb });
        else if (cfg.provider === "turnstile" && w.turnstile?.render) widget.current = w.turnstile.render(ref.current, { sitekey: cfg.site_key, callback: cb });
        else if (cfg.provider !== "recaptcha_v3") setTimeout(render, 150);
      };
      render();
    });
    return () => {
      cancelled = true;
    };
  }, [cfg]);
  const get = useCallback(async (): Promise<string | undefined> => {
    if (!cfg) return undefined;
    const w = window as any;
    if (cfg.provider === "recaptcha_v3" && w.grecaptcha?.execute) {
      return await new Promise<string>((res) => w.grecaptcha.ready(() => w.grecaptcha.execute(cfg.site_key, { action: "login" }).then(res)));
    }
    const tok = token.current ?? undefined;
    // Tokens are single use.
    token.current = null;
    try {
      if (cfg.provider === "recaptcha_v2") w.grecaptcha?.reset(widget.current);
      if (cfg.provider === "hcaptcha") w.hcaptcha?.reset(widget.current);
      if (cfg.provider === "turnstile") w.turnstile?.reset(widget.current);
    } catch {
      /* widget not ready */
    }
    return tok;
  }, [cfg]);
  const el = cfg && cfg.provider !== "recaptcha_v3" ? <div ref={ref} style={{ display: "flex", justifyContent: "center" }} /> : <div ref={ref} />;
  return { el, get };
}

// ---------------------------------------------------------------------------
// Stages
// ---------------------------------------------------------------------------

function Identify({ flow, busy, step, setError }: { flow: Flow; busy: boolean; step: StepFn; setError: (e: string | null) => void }) {
  const [mode, setMode] = useState<"password" | "code" | "register" | "forgot">("password");
  const [resetDone, setResetDone] = useState(false);
  const [login, setLogin] = useState(flow.login_hint ?? "");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [codeSent, setCodeSent] = useState(false);
  const captcha = useCaptcha(flow.captcha);
  const has = (m: Method) => flow.methods.includes(m);

  const passkey = async () => {
    try {
      const options = await flowCall("POST", `/login/flows/${encodeURIComponent(flow.id)}/passkey/options`, {});
      const credential = await getPasskey(options);
      await step("passkey", { credential });
    } catch (e) {
      if ((e as Error).name !== "NotAllowedError") setError((e as Error).message);
    }
  };

  if (mode === "register") return <Register flow={flow} busy={busy} step={step} onBack={() => setMode("password")} captcha={captcha} />;
  if (mode === "forgot")
    return (
      <ForgotPassword
        busy={busy}
        step={step}
        login={login}
        captcha={captcha}
        onDone={() => {
          setResetDone(true);
          setPassword("");
          setMode("password");
        }}
        onBack={() => setMode("password")}
      />
    );

  return (
    <div className="stack">
      {flow.step_up ? <Alert kind="info">{t("login.reauth", "Please confirm it's you to continue.")}</Alert> : null}
      {mode === "password" && has("password") ? (
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            await step("password", { username: login, password, captcha_token: await captcha.get() });
          }}
        >
          <Field label={t("login.username", "Email or username")}>
            <input autoFocus autoComplete="username webauthn" value={login} onChange={(e) => setLogin(e.target.value)} required />
          </Field>
          <Field label={t("login.password", "Password")}>
            <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </Field>
          {captcha.el}
          {resetDone ? <Alert kind="info">{t("reset.done", "Your password was changed. Sign in with the new one.")}</Alert> : null}
          <Button type="submit" kind="primary" block busy={busy}>
            {t("login.submit", "Sign in")}
          </Button>
          <Button kind="link" onClick={() => setMode("forgot")}>
            {t("login.forgot", "Forgot your password?")}
          </Button>
        </form>
      ) : null}
      {mode === "code" ? (
        <form
          className="stack"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!codeSent) {
              const r = await step("otp/send", { channel: "email", login, captcha_token: await captcha.get() });
              if (r) setCodeSent(true);
            } else {
              await step("otp/verify", { code: code.trim() });
            }
          }}
        >
          <Field label={t("login.email", "Email")}>
            <input type="email" autoFocus autoComplete="email" value={login} onChange={(e) => setLogin(e.target.value)} required disabled={codeSent} />
          </Field>
          {codeSent ? (
            <>
              <Alert kind="info">{t("login.code_sent", "If an account exists for this address, we sent it a code and a sign-in link. Enter the code, or open the link in this browser.")}</Alert>
              <Field label={t("login.code", "Code")}>
                <input className="code" inputMode="numeric" autoComplete="one-time-code" autoFocus value={code} onChange={(e) => setCode(e.target.value)} maxLength={10} required />
              </Field>
            </>
          ) : (
            captcha.el
          )}
          <Button type="submit" kind="primary" block busy={busy}>
            {codeSent ? t("login.verify", "Verify") : t("login.send_code", "Email me a code")}
          </Button>
          <Button kind="link" onClick={() => { setMode("password"); setCodeSent(false); }}>
            {t("login.use_password", "Use a password instead")}
          </Button>
        </form>
      ) : null}

      {(has("passkey") && passkeysSupported()) || (has("email_otp") && mode === "password") || flow.idps.length > 0 ? (
        <div className="divider">{t("login.or", "or")}</div>
      ) : null}
      <div className="method-list">
        {has("passkey") && passkeysSupported() ? (
          <Button block busy={busy} onClick={passkey}>
            🔑 {t("login.passkey", "Sign in with a passkey")}
          </Button>
        ) : null}
        {has("email_otp") && mode === "password" ? (
          <Button block onClick={() => setMode("code")}>
            ✉️ {t("login.email_code", "Email me a sign-in code")}
          </Button>
        ) : null}
        {flow.idps.map((i) => (
          <a key={i.id} className="btn block" href={pub(`/login/flows/${encodeURIComponent(flow.id)}/idp/${encodeURIComponent(i.id)}`)}>
            {i.label}
          </a>
        ))}
      </div>
      {flow.registration ? (
        <div className="row" style={{ justifyContent: "center" }}>
          <span className="muted">{t("login.no_account", "No account?")}</span>
          <Button kind="link" onClick={() => setMode("register")}>
            {t("login.register", "Create one")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

function ForgotPassword({
  busy,
  step,
  login: initial,
  captcha,
  onDone,
  onBack,
}: {
  busy: boolean;
  step: StepFn;
  login: string;
  captcha: ReturnType<typeof useCaptcha>;
  onDone: () => void;
  onBack: () => void;
}) {
  const [login, setLogin] = useState(initial);
  const [sent, setSent] = useState(false);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!sent) {
          if (await step("password/forgot", { login, captcha_token: await captcha.get() })) setSent(true);
        } else if (await step("password/reset", { code: code.trim(), password })) {
          onDone();
        }
      }}
    >
      <h2>{t("reset.title", "Reset your password")}</h2>
      <Field label={t("login.username", "Email or username")}>
        <input autoFocus autoComplete="username" value={login} onChange={(e) => setLogin(e.target.value)} required disabled={sent} />
      </Field>
      {sent ? (
        <>
          <Alert kind="info">{t("reset.sent", "If the account has a verified email address, we sent it a code.")}</Alert>
          <Field label={t("login.code", "Code")}>
            <input className="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} maxLength={10} required />
          </Field>
          <Field label={t("reset.new_password", "New password")} hint={t("reset.hint", "Use a long password you don't use anywhere else.")}>
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={8} />
          </Field>
        </>
      ) : (
        captcha.el
      )}
      <Button type="submit" kind="primary" block busy={busy}>
        {sent ? t("reset.submit", "Set new password") : t("reset.send", "Email me a code")}
      </Button>
      <Button kind="link" onClick={onBack}>
        {t("reset.back", "Back to sign in")}
      </Button>
    </form>
  );
}

function Register({ flow, busy, step, onBack, captcha }: { flow: Flow; busy: boolean; step: StepFn; onBack: () => void; captcha: ReturnType<typeof useCaptcha> }) {
  const [f, setF] = useState({ email: flow.login_hint ?? "", password: "", given_name: "", family_name: "" });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        await step("register", { ...f, given_name: f.given_name || undefined, family_name: f.family_name || undefined, captcha_token: await captcha.get() });
      }}
    >
      <h2>{t("register.title", "Create your account")}</h2>
      <div className="grid2">
        <Field label={t("register.given_name", "First name")}>
          <input autoComplete="given-name" value={f.given_name} onChange={set("given_name")} />
        </Field>
        <Field label={t("register.family_name", "Last name")}>
          <input autoComplete="family-name" value={f.family_name} onChange={set("family_name")} />
        </Field>
      </div>
      <Field label={t("register.email", "Email")}>
        <input type="email" autoComplete="email" value={f.email} onChange={set("email")} required />
      </Field>
      <Field label={t("register.password", "Password")} hint={t("register.password_hint", "Use a long password you don't use anywhere else.")}>
        <input type="password" autoComplete="new-password" value={f.password} onChange={set("password")} minLength={12} required />
      </Field>
      {captcha.el}
      <Button type="submit" kind="primary" block busy={busy}>
        {t("register.submit", "Create account")}
      </Button>
      <Button kind="link" onClick={onBack}>
        {t("register.back", "I already have an account")}
      </Button>
    </form>
  );
}

const METHOD_LABEL: Record<Method, [string, string]> = {
  totp: ["📱", "Authenticator app"],
  passkey: ["🔑", "Passkey or security key"],
  email_otp: ["✉️", "Code by email"],
  sms_otp: ["💬", "Code by text message"],
  recovery_code: ["🛟", "Recovery code"],
  password: ["🔒", "Password"],
};

function StepUp({ flow, busy, step, setError, setInfo }: { flow: Flow; busy: boolean; step: StepFn; setError: (e: string | null) => void; setInfo: (s: string | null) => void }) {
  const methods = flow.methods;
  const [method, setMethod] = useState<Method | null>(methods.length === 1 ? methods[0] : methods.includes("totp") ? "totp" : (methods[0] ?? null));
  const [value, setValue] = useState("");
  const [sent, setSent] = useState(flow.otp_sent);

  useEffect(() => {
    setValue("");
  }, [method]);

  const passkey = async () => {
    try {
      const options = await flowCall("POST", `/login/flows/${encodeURIComponent(flow.id)}/passkey/options`, {});
      const credential = await getPasskey(options);
      await step("passkey", { credential });
    } catch (e) {
      if ((e as Error).name !== "NotAllowedError") setError((e as Error).message);
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    switch (method) {
      case "password":
        await step("password", { password: value });
        break;
      case "totp":
        await step("totp", { code: value.replace(/\s/g, "") });
        break;
      case "recovery_code":
        await step("recovery", { code: value.trim() });
        break;
      case "email_otp":
      case "sms_otp":
        if (!sent) {
          const r = await step("otp/send", { channel: method === "email_otp" ? "email" : "sms" });
          if (r) {
            setSent(true);
            setInfo(t("login.code_sent_you", "We sent you a code."));
          }
        } else {
          await step("otp/verify", { code: value.trim() });
        }
        break;
      default:
        break;
    }
  };

  if (methods.length === 0) {
    return <Alert>{flow.message ?? t("login.no_methods", "No sign-in method is available for your account. Contact your administrator.")}</Alert>;
  }

  return (
    <div className="stack">
      <div>
        {flow.user ? (
          <div className="muted small">
            {t("login.signing_in_as", "Signing in as")} <strong>{flow.user.display}</strong>
          </div>
        ) : null}
        <h2 style={{ marginTop: 6 }}>{t("login.verify_title", "Verify it's you")}</h2>
        {flow.message ? <p className="muted">{flow.message}</p> : null}
      </div>
      {method === "passkey" ? (
        <Button kind="primary" block busy={busy} onClick={passkey}>
          🔑 {t("login.use_passkey", "Use your passkey")}
        </Button>
      ) : method ? (
        <form className="stack" onSubmit={submit}>
          {(method === "email_otp" || method === "sms_otp") && !sent ? (
            <p className="muted">{method === "email_otp" ? t("login.email_explain", "We'll email a code to your verified address.") : t("login.sms_explain", "We'll text a code to your verified phone.")}</p>
          ) : (
            <Field label={method === "password" ? t("login.password", "Password") : method === "recovery_code" ? t("login.recovery_code", "Recovery code") : t("login.code", "Code")}>
              <input
                autoFocus
                className={method === "password" || method === "recovery_code" ? undefined : "code"}
                type={method === "password" ? "password" : "text"}
                inputMode={method === "totp" || method.endsWith("otp") ? "numeric" : undefined}
                autoComplete={method === "password" ? "current-password" : "one-time-code"}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                required
              />
            </Field>
          )}
          <Button type="submit" kind="primary" block busy={busy}>
            {(method === "email_otp" || method === "sms_otp") && !sent ? t("login.send_code_btn", "Send code") : t("login.verify", "Verify")}
          </Button>
          {(method === "email_otp" || method === "sms_otp") && sent ? (
            <Button kind="link" onClick={() => setSent(false)}>
              {t("login.resend", "Send a new code")}
            </Button>
          ) : null}
        </form>
      ) : null}
      {methods.length > 1 ? (
        <>
          <div className="divider">{t("login.other_method", "or use")}</div>
          <div className="method-list">
            {methods
              .filter((m) => m !== method && (m !== "passkey" || passkeysSupported()))
              .map((m) => (
                <Button key={m} block onClick={() => setMethod(m)}>
                  {METHOD_LABEL[m][0]} {t(`method.${m}`, METHOD_LABEL[m][1])}
                </Button>
              ))}
          </div>
        </>
      ) : null}
      {flow.attempts_remaining <= 2 ? <div className="muted small">{flow.attempts_remaining} attempts left</div> : null}
    </div>
  );
}

function EnrollTotp({ flow, busy, step, setError }: { flow: Flow; busy: boolean; step: StepFn; setError: (e: string | null) => void }) {
  const [enroll, setEnroll] = useState<{ secret: string; uri: string } | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    flowCall("POST", `/login/flows/${encodeURIComponent(flow.id)}/totp/enroll`, {})
      .then(async (r) => {
        setEnroll(r);
        setQr(await QRCode.toDataURL(r.uri, { margin: 1, width: 200 }));
      })
      .catch((e) => setError((e as Error).message));
  }, [flow.id, setError]);
  const grouped = useMemo(() => enroll?.secret.match(/.{1,4}/g)?.join(" ") ?? "", [enroll]);
  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        await step("totp", { code: code.replace(/\s/g, "") });
      }}
    >
      <h2>{t("enroll.title", "Set up two-step verification")}</h2>
      <p className="muted">{t("enroll.explain", "Your organization requires a second step when you sign in. Scan this code with an authenticator app, then enter the 6-digit code it shows.")}</p>
      {qr ? (
        <div className="qr">
          <img src={qr} alt="QR code for your authenticator app" width={200} height={200} />
        </div>
      ) : (
        <div className="center" style={{ minHeight: 200 }}>
          <Spinner />
        </div>
      )}
      {enroll ? (
        <details>
          <summary className="small muted">{t("enroll.manual", "Can't scan? Enter the key manually")}</summary>
          <div className="secret" style={{ marginTop: 6 }}>
            {grouped}
          </div>
        </details>
      ) : null}
      <Field label={t("login.code", "Code")}>
        <input className="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} maxLength={8} required />
      </Field>
      <Button type="submit" kind="primary" block busy={busy} disabled={!enroll}>
        {t("enroll.submit", "Verify and continue")}
      </Button>
    </form>
  );
}

function VerifyEmail({ busy, step, otpSent, setInfo }: { busy: boolean; step: StepFn; otpSent: boolean; setInfo: (s: string | null) => void }) {
  const [sent, setSent] = useState(otpSent);
  const [code, setCode] = useState("");
  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        if (!sent) {
          const r = await step("otp/send", { channel: "email" });
          if (r) {
            setSent(true);
            setInfo(t("verify.sent", "We sent a code to your email address."));
          }
        } else {
          await step("otp/verify", { code: code.trim() });
        }
      }}
    >
      <h2>{t("verify.title", "Verify your email")}</h2>
      <p className="muted">{t("verify.explain", "Confirm your email address to finish signing in.")}</p>
      {sent ? (
        <Field label={t("login.code", "Code")}>
          <input className="code" inputMode="numeric" autoComplete="one-time-code" autoFocus value={code} onChange={(e) => setCode(e.target.value)} required />
        </Field>
      ) : null}
      <Button type="submit" kind="primary" block busy={busy}>
        {sent ? t("login.verify", "Verify") : t("verify.send", "Send code")}
      </Button>
      {sent ? (
        <Button kind="link" onClick={() => setSent(false)}>
          {t("login.resend", "Send a new code")}
        </Button>
      ) : null}
    </form>
  );
}

function Consent({ flow, busy, step }: { flow: Flow; busy: boolean; step: StepFn }) {
  const scopes = flow.scopes ?? [];
  const details = flow.authorization_details ?? [];
  return (
    <div className="stack">
      <h2>
        {flow.client?.name ?? "This application"} {t("consent.wants", "wants to")}
      </h2>
      <ul style={{ margin: 0, paddingLeft: 18 }}>
        {scopes.map((s) => (
          <li key={s}>{t(`scope.${s}`, SCOPE_TEXT[s] ?? s)}</li>
        ))}
      </ul>
      {details.length ? (
        <ul className="consent-details" aria-label={t("consent.details", "Requested permissions")}>
          {details.map((d, i) => (
            <li key={i}>
              <strong>{d.description}</strong>
              <dl>
                {Object.entries(d.detail)
                  .filter(([k]) => k !== "type")
                  .map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd>{Array.isArray(v) && v.every((x) => typeof x === "string") ? v.join(", ") : typeof v === "string" ? v : JSON.stringify(v)}</dd>
                    </div>
                  ))}
              </dl>
            </li>
          ))}
        </ul>
      ) : null}
      {flow.user ? (
        <p className="muted small">
          {t("consent.as", "You are signed in as")} {flow.user.display}.
        </p>
      ) : null}
      <div className="row">
        <Button className="spacer" busy={busy} onClick={() => void step("consent", { approve: false })}>
          {t("consent.deny", "Deny")}
        </Button>
        <Button className="spacer" kind="primary" busy={busy} onClick={() => void step("consent", { approve: true })}>
          {t("consent.allow", "Allow")}
        </Button>
      </div>
    </div>
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const text = codes.join("\n");
  return (
    <div className="stack">
      <h2>{t("recovery.title", "Save your recovery codes")}</h2>
      <p className="muted">{t("recovery.explain", "If you lose your device, each of these codes signs you in once. Store them somewhere safe; they won't be shown again.")}</p>
      <div className="codes">
        {codes.map((c) => (
          <span key={c}>{c}</span>
        ))}
      </div>
      <div className="row">
        <Button small onClick={() => navigator.clipboard?.writeText(text)}>
          Copy
        </Button>
        <Button
          small
          onClick={() => {
            const a = document.createElement("a");
            a.href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/plain" }));
            a.download = "recovery-codes.txt";
            a.click();
          }}
        >
          Download
        </Button>
      </div>
      <label className="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        {t("recovery.saved", "I have saved these codes")}
      </label>
      <Button kind="primary" block disabled={!saved} onClick={onDone}>
        {t("login.continue", "Continue")}
      </Button>
    </div>
  );
}
