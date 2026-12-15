import { useEffect, useId, useState } from "react";
import type { ReactNode } from "react";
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

export interface WorkspacePickerLabels {
  organization?: string;
  project?: string;
  noOrganization?: string;
  noProject?: string;
}

export interface WorkspaceSelectProps {
  /** Forward to the control so the visible caption labels it. */
  id: string;
  kind: "organization" | "project";
  value: string;
  options: { value: string; label: string }[];
  disabled: boolean;
  /** Pass an empty string or undefined to clear the selection. */
  onChange: (value: string | undefined) => void;
}

export interface WorkspacePickerProps {
  /** Management API URL or path when mounted somewhere other than /api/v1. The browser session is same-origin. */
  apiBase?: string;
  className?: string;
  labels?: WorkspacePickerLabels;
  renderSelect?: (props: WorkspaceSelectProps) => ReactNode;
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

function nativeSelect({ id, value, options, disabled, onChange }: WorkspaceSelectProps) {
  return <select id={id} value={value} disabled={disabled} onChange={(event) => onChange(event.target.value)}>
    {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
  </select>;
}

/** Apply a workspace as soon as either selector changes, then get new OIDC tokens. */
export function WorkspacePicker({ apiBase = "/api/v1", className, labels, renderSelect = nativeSelect, signinArgs }: WorkspacePickerProps) {
  const id = useId();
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
  const disabled = busy || !!activeNavigator;
  function field(kind: WorkspaceSelectProps["kind"], caption: string, empty: string, value: string | null | undefined,
    items: Option[] | undefined, onChange: (value: string | null) => void) {
    const controlId = `${id}-${kind}`;
    const unavailable = disabled || !items;
    const options = [{ value: "", label: empty }, ...(items ?? []).map(({ id, name }) => ({ value: id, label: name }))];
    return <label htmlFor={controlId}>
      {caption}
      {renderSelect({
        id: controlId, kind, value: value ?? "", options, disabled: unavailable,
        onChange: (next) => { if (!unavailable) onChange(next || null); },
      })}
    </label>;
  }
  return <div className={className}>
    {workspace ? <>
      {field("organization", labels?.organization ?? "Organization", labels?.noOrganization ?? "No organization", orgId,
        selection?.orgs, (org) => { void select({ org_id: org, project_id: null }); })}
      {orgId ? field("project", labels?.project ?? "Project (optional)", labels?.noProject ?? "No project", workspace.project_id,
        projectOptions, (project) => { void select({ org_id: orgId, project_id: project }); }) : null}
    </> : null}
    {!sid ? <div role="alert">This OIDC session has no session identifier.</div> : null}
    {error ? <div role="alert">{error}</div> : null}
  </div>;
}
