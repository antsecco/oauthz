import { useState } from "react";
import { Alert, Button, Card, ErrorText, Field, Loading, PageHead, useAction, useLoad } from "../components/ui";
import { CreateProject, type ProjectOption } from "../console/Apps";
import { CreateOrg, type Org } from "../console/Orgs";
import { api, qs } from "../lib/api";
import { canCreateOrg, useMe } from "../lib/me";

export function WorkspacePage() {
  const { me } = useMe();
  return (
    <>
      <PageHead title="Workspace" sub="Choose the organization and optional project to include in your sign-in identity." />
      {me.user && !me.impersonation ? <WorkspacePicker /> : <Alert>Sign in as yourself to change your workspace.</Alert>}
    </>
  );
}

function WorkspacePicker() {
  const { me, reload } = useMe();
  const [orgId, setOrgId] = useState(me.workspace?.org_id ?? "");
  const [projectId, setProjectId] = useState(me.workspace?.project_id ?? "");
  const [saved, setSaved] = useState(false);
  const action = useAction();
  const orgs = useLoad(() => api.list<Org>("/api/v1/orgs?member_only=true", "orgs"));
  const projects = useLoad(
    () => orgId ? api.list<ProjectOption>("/api/v1/projects" + qs({ org_id: orgId }), "projects") : Promise.resolve([]), [orgId],
  );
  const manage = useLoad(
    () => orgId
      ? api.post<{ allowed: boolean }>("/api/v1/authz/check", { object: `org:${orgId}`, relation: "can_manage" }).then((p) => p.allowed ? orgId : "")
      : Promise.resolve(""), [orgId],
  );
  const availableProjects = (projects.data ?? []).filter((project) => project.org_id === orgId);

  function chooseOrg(id: string) {
    setOrgId(id);
    setProjectId("");
    setSaved(false);
  }

  return (
    <Card title="Working context">
      <form className="stack" onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => {
          await api.put("/api/v1/me/workspace", { org_id: orgId || null, project_id: projectId || null });
          setSaved(true);
          reload();
        });
      }}>
        <ErrorText error={orgs.error} />
        {orgs.loading && !orgs.data ? <Loading /> : null}
        <Field label="Organization">
          <select value={orgId} disabled={action.busy || orgs.loading} onChange={(e) => chooseOrg(e.target.value)}>
            <option value="">No organization</option>
            {(orgs.data ?? []).map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
          </select>
        </Field>
        {orgs.data?.length === 0 ? <p>You have no organizations available.</p> : null}
        {orgId ? (
          <>
            <ErrorText error={projects.error || manage.error} />
            <Field label="Project (optional)">
              <select value={projectId} disabled={action.busy || projects.loading} onChange={(e) => {
                setSaved(false);
                setProjectId(e.target.value);
              }}>
                <option value="">No project</option>
                {availableProjects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
              </select>
            </Field>
            {!projects.loading && !projects.error && availableProjects.length === 0 ? <p>No projects are available in this organization.</p> : null}
          </>
        ) : null}
        <ErrorText error={action.error} />
        {saved ? <output>Workspace saved.</output> : null}
        <div><Button kind="primary" type="submit" busy={action.busy} disabled={orgs.loading || (!!orgId && projects.loading)}>Save workspace</Button></div>
      </form>
      <div className="row">
        {canCreateOrg(me) ? <CreateOrg topLevel onCreated={(org) => {
          orgs.reload();
          chooseOrg(org.id);
        }} /> : null}
        {orgId && manage.data === orgId ? <CreateProject key={orgId} orgId={orgId} onCreated={(project) => {
          setProjectId(project.id);
          setSaved(false);
          projects.reload();
        }} /> : null}
      </div>
    </Card>
  );
}
