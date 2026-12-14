import { useEffect, useState } from "react";
import { useAuth } from "react-oidc-context";
import type { AuthContextProps } from "react-oidc-context";
import { returnLocation } from "./session.js";

interface Workspace {
  org_id: string | null;
  project_id: string | null;
}

interface Option {
  id: string;
  name: string;
}

export interface WorkspacePickerProps {
  /** Management API URL or path when mounted somewhere other than /api/v1. The browser session is same-origin. */
  apiBase?: string;
  className?: string;
  signinArgs?: Parameters<AuthContextProps["signinRedirect"]>[0];
}

async function management<T>(apiBase: string, path: string, signal?: AbortSignal, body?: Workspace): Promise<T> {
  const base = new URL(apiBase, window.location.origin);
  if (base.origin !== window.location.origin) throw new Error("Workspace selection needs the same origin as oauthz");
  const response = await fetch(base.href.replace(/\/$/, "") + path, {
    method: body ? "PUT" : "GET",
    headers: { "X-OAuthz-CSRF": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    const problem = await response.json().catch(() => null) as { detail?: string } | null;
    throw new Error(problem?.detail ?? `Workspace request failed (${response.status})`);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

async function options(apiBase: string, path: string, key: "orgs" | "projects", signal: AbortSignal): Promise<Option[]> {
  const all: Option[] = [];
  let next: string | null = null;
  do {
    const after = next ? `&after=${encodeURIComponent(next)}` : "";
    const page: Partial<Record<"orgs" | "projects", Option[]>> & { next: string | null } =
      await management(apiBase, `${path}&limit=100${after}`, signal);
    all.push(...(page[key] ?? []));
    next = page.next;
  } while (next);
  return all;
}

/** Apply a workspace as soon as either selector changes, then get new OIDC tokens. */
export function WorkspacePicker({ apiBase = "/api/v1", className, signinArgs }: WorkspacePickerProps) {
  const { isAuthenticated, user, activeNavigator, signinRedirect } = useAuth();
  const sid = isAuthenticated ? user?.profile.sid : undefined;
  const [selection, setSelection] = useState<{ sid: string; workspace: Workspace; orgs: Option[] }>();
  const [projects, setProjects] = useState<{ orgId: string; items: Option[] }>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const workspace = sid && selection?.sid === sid ? selection.workspace : undefined;
  const orgId = workspace?.org_id;

  useEffect(() => {
    if (!sid) return;
    const request = new AbortController();
    setError(undefined);
    setSelection(undefined);
    setProjects(undefined);
    void (async () => {
      const me = await management<{ session_id: string | null; workspace: Workspace }>(apiBase, "/me", request.signal);
      if (me.session_id !== sid) throw new Error("Sign in again to use the same oauthz session for your workspace");
      const orgs = await options(apiBase, "/orgs?member_only=true", "orgs", request.signal);
      if (!request.signal.aborted) setSelection({ sid, workspace: me.workspace, orgs });
    })().catch((cause) => {
      if (!request.signal.aborted) setError(String(cause));
    });
    return () => request.abort();
  }, [apiBase, sid]);

  useEffect(() => {
    if (!orgId) return;
    const request = new AbortController();
    setProjects(undefined);
    void options(apiBase, `/projects?org_id=${encodeURIComponent(orgId)}`, "projects", request.signal)
      .then((items) => {
        if (!request.signal.aborted) setProjects({ orgId, items });
      })
      .catch((cause) => {
        if (!request.signal.aborted) setError(String(cause));
      });
    return () => request.abort();
  }, [apiBase, orgId]);

  async function select(next: Workspace) {
    if (!selection || busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await management(apiBase, "/me/workspace", undefined, next);
      setSelection({ ...selection, workspace: next });
      await signinRedirect({ state: returnLocation(), ...signinArgs });
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(false);
    }
  }

  if (!isAuthenticated) return null;
  const projectOptions = projects?.orgId === orgId ? projects?.items : undefined;
  return <div className={className}>
    {workspace ? <>
      <label>
        Organization
        <select value={orgId ?? ""} disabled={busy || !!activeNavigator}
          onChange={(e) => { void select({ org_id: e.target.value || null, project_id: null }); }}>
          <option value="">No organization</option>
          {selection?.orgs.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
        </select>
      </label>
      {orgId ? <label>
        Project (optional)
        <select value={workspace.project_id ?? ""} disabled={busy || !!activeNavigator || !projectOptions}
          onChange={(e) => { void select({ org_id: orgId, project_id: e.target.value || null }); }}>
          <option value="">No project</option>
          {projectOptions?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
        </select>
      </label> : null}
    </> : null}
    {!sid ? <div role="alert">This OIDC session has no session identifier.</div> : null}
    {error ? <div role="alert">{error}</div> : null}
  </div>;
}
