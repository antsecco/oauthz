import { useState } from "react";
import { api, enc } from "../lib/api";
import { items } from "../lib/me";
import { Badge, Button, Card, Check, Confirm, ErrorText, Field, Modal, SecretOnce, Table, Time, useLoad } from "../components/ui";
import { FormModal } from "./forms";

type SetupLink = { id: string; name: string; sso: boolean; scim: boolean; expires_at: string; last_used_at: string | null; revoked_at: string | null; created_at: string };

function status(l: SetupLink) {
  if (l.revoked_at) return <Badge tone="bad">revoked</Badge>;
  if (new Date(l.expires_at) <= new Date()) return <Badge tone="warn">expired</Badge>;
  return <Badge tone="good">active</Badge>;
}

/** Setup links that hand an org's SSO and SCIM setup to a customer's IT admin. */
export function SetupLinksPanel({ orgId }: { orgId: string }) {
  const path = `/api/v1/orgs/${enc(orgId)}/setup-links`;
  const l = useLoad(() => api.get(path), [path]);
  const [name, setName] = useState("");
  const [days, setDays] = useState("7");
  const [sso, setSso] = useState(true);
  const [scim, setScim] = useState(true);
  const [url, setUrl] = useState<string | null>(null);
  return (
    <>
      <ErrorText error={l.error} />
      {url ? (
        <Modal title="New setup link" onClose={() => setUrl(null)}>
          <div className="stack">
            <SecretOnce label="setup link" value={url} />
            <p className="muted" style={{ margin: 0 }}>Send it to the customer's IT admin. Anyone holding it can configure this organization's SSO and SCIM until it expires.</p>
            <div className="row end"><Button kind="primary" onClick={() => setUrl(null)}>Done</Button></div>
          </div>
        </Modal>
      ) : null}
      <Card flush title="Setup links" actions={
        <FormModal label="New setup link" title="New setup link" submit={async () => {
          const r = await api.post(path, { name, expires_in: Math.round(Number(days) * 24 * 3600), sso, scim });
          setUrl(r.url);
          setName("");
          l.reload();
        }}>
          {() => (
            <>
              <Field label="For" hint="Whom the link is for, e.g. the customer's IT team."><input autoFocus required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme IT" /></Field>
              <Field label="Expires after (days)"><input type="number" min={1} max={30} required value={days} onChange={(e) => setDays(e.target.value)} /></Field>
              <Check label="Configure single sign-on (SAML or OIDC)" checked={sso} onChange={setSso} />
              <Check label="Create SCIM tokens" checked={scim} onChange={setScim} />
            </>
          )}
        </FormModal>
      }>
        <p className="muted" style={{ margin: "0 16px 12px" }}>A setup link lets someone without an account, such as a customer's IT admin, configure this organization's identity provider and SCIM provisioning. It works until it expires or is revoked; what it configured stays.</p>
        <Table rows={l.data ? items<SetupLink>(l.data, "setup_links") : undefined} rowKey={(x) => x.id} empty="No setup links." cols={[
          { h: "For", c: (x) => x.name },
          { h: "Allows", c: (x) => [x.sso ? "SSO" : null, x.scim ? "SCIM" : null].filter(Boolean).join(", ") },
          { h: "Status", c: status },
          { h: "Expires", c: (x) => <Time at={x.expires_at} /> },
          { h: "Last used", c: (x) => <Time at={x.last_used_at} /> },
          { h: "", cls: "right", c: (x) => (x.revoked_at ? null : <Confirm label="Revoke" question="Revoke this setup link? What it configured stays." onConfirm={async () => { await api.del(`/api/v1/setup-links/${enc(x.id)}`); l.reload(); }} />) },
        ]} />
      </Card>
    </>
  );
}
