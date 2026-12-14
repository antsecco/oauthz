import { useEffect, useRef, useState } from "react";
import type { ButtonHTMLAttributes, ReactNode } from "react";
import { hasAuthParams, useAuth } from "react-oidc-context";
import type { AuthContextProps } from "react-oidc-context";

type SigninArgs = Parameters<AuthContextProps["signinRedirect"]>[0];
type SignoutArgs = Parameters<AuthContextProps["signoutRedirect"]>[0];

export function returnLocation() {
  const { pathname, search, hash } = window.location;
  return { returnTo: pathname + search + hash };
}

type ButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "onClick" | "type">;
export interface LoginButtonProps extends ButtonProps {
  args?: SigninArgs;
}
export interface LogoutButtonProps extends ButtonProps {
  args?: SignoutArgs;
}

function AuthButton({ action, disabled, children, ...props }: ButtonProps & { action: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  return <>
    <button {...props} type="button" disabled={disabled || busy} onClick={async () => {
      setBusy(true);
      setError(undefined);
      try {
        await action();
      } catch (cause) {
        setError(String(cause));
      } finally {
        setBusy(false);
      }
    }}>{children}</button>
    {error ? <div role="alert">{error}</div> : null}
  </>;
}

export function LoginButton({ args, children = "Sign in", disabled, ...props }: LoginButtonProps) {
  const auth = useAuth();
  return <AuthButton {...props} disabled={disabled || auth.isLoading || !!auth.activeNavigator}
    action={() => auth.signinRedirect({ state: returnLocation(), ...args })}>{children}</AuthButton>;
}

export function LogoutButton({ args, children = "Sign out", disabled, ...props }: LogoutButtonProps) {
  const auth = useAuth();
  return <AuthButton {...props} disabled={disabled || auth.isLoading || !!auth.activeNavigator}
    action={() => auth.signoutRedirect(args)}>{children}</AuthButton>;
}

export interface RequireLoginProps {
  children: ReactNode;
  loading?: ReactNode;
  renderError?: (error: Error) => ReactNode;
  /** Override the UserInfo URL advertised in the issuer's discovery document. */
  userInfoUrl?: string;
  signinArgs?: SigninArgs;
}

async function discoverUserInfo(authority: string, signal: AbortSignal): Promise<string> {
  const response = await fetch(authority.replace(/\/$/, "") + "/.well-known/openid-configuration", { signal });
  if (!response.ok) throw new Error("OIDC discovery failed");
  const metadata = await response.json() as { userinfo_endpoint?: string };
  if (!metadata.userinfo_endpoint) throw new Error("The issuer did not advertise a UserInfo endpoint");
  return metadata.userinfo_endpoint;
}

/** Render protected content after online session validation and redirect signed-out users. */
export function RequireLogin({ children, loading = null, renderError, userInfoUrl, signinArgs }: RequireLoginProps) {
  const { user, isLoading, isAuthenticated, activeNavigator, error: oidcError, signinRedirect, removeUser, settings, events } = useAuth();
  const token = isAuthenticated ? user?.access_token : undefined;
  const endpoint = userInfoUrl ?? settings.metadata?.userinfo_endpoint;
  const [verifiedToken, setVerifiedToken] = useState<string>();
  const [error, setError] = useState<Error>();
  const redirecting = useRef(false);

  useEffect(() => {
    if (!token || isLoading || activeNavigator) return;
    let pending: AbortController | undefined;
    async function verify() {
      if (document.visibilityState === "hidden") return;
      pending?.abort();
      const request = new AbortController();
      pending = request;
      try {
        const url = endpoint ?? await discoverUserInfo(settings.authority, request.signal);
        const response = await fetch(url, {
          headers: { Authorization: `Bearer ${token}` },
          cache: "no-store",
          signal: request.signal,
        });
        if (request.signal.aborted) return;
        if (response.status === 401) {
          setError(undefined);
          setVerifiedToken(undefined);
          await removeUser();
        } else if (response.ok) {
          setError(undefined);
          setVerifiedToken(token);
        } else {
          throw new Error(`Session verification failed (${response.status})`);
        }
      } catch (cause) {
        if (!request.signal.aborted) setError(cause instanceof Error ? cause : new Error(String(cause)));
      }
    }
    void verify();
    document.addEventListener("visibilitychange", verify);
    window.addEventListener("pageshow", verify);
    const unsubscribe = events.addSilentRenewError((cause) => {
      if ("error" in cause && cause.error === "invalid_grant") {
        pending?.abort();
        setVerifiedToken(undefined);
        void removeUser().catch(setError);
      }
    });
    return () => {
      pending?.abort();
      unsubscribe();
      document.removeEventListener("visibilitychange", verify);
      window.removeEventListener("pageshow", verify);
    };
  }, [token, endpoint, settings.authority, isLoading, activeNavigator, removeUser, events]);

  useEffect(() => {
    if (isAuthenticated) {
      redirecting.current = false;
      return;
    }
    if (isLoading || activeNavigator || oidcError || error || hasAuthParams() || redirecting.current) return;
    redirecting.current = true;
    void signinRedirect({ state: returnLocation(), ...signinArgs }).catch(setError);
  }, [isAuthenticated, isLoading, activeNavigator, oidcError, error, signinRedirect, signinArgs]);

  const failure = oidcError ?? error;
  if (failure) return renderError ? renderError(failure) : <div role="alert">{failure.message}</div>;
  return !isLoading && !activeNavigator && token && verifiedToken === token ? children : loading;
}
