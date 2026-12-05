import { useEffect, useState } from "react";
import { api, qs } from "../lib/api";
import { items } from "../lib/me";
import { Badge, Button, Card, ErrorText, Field, Id, Modal, Table, Time, useAction } from "./ui";

interface AuditEvent {
  seq: number;
  id: string;
  org_id: string | null;
  event_type: string;
  actor_type: string;
  actor_id: string | null;
  actor_cred_id: string | null;
  resource_type: string | null;
  resource_id: string | null;
  request_id: string | null;
  ip: string | null;
  user_agent: string | null;
  data: unknown;
  created_at: string;
}

function tone(t: string): "good" | "bad" | "warn" | undefined {
  if (/failed|locked|denied|revoked|deleted|removed/.test(t)) return "bad";
  if (/created|added|succeeded|verified/.test(t)) return "good";
  if (/reset|changed|updated/.test(t)) return "warn";
  return undefined;
}

/** Newest-first audit events with filters (`filters`) and cursor paging. */
export function AuditTable({ path, filters = false, fixed = {} }: { path: string; filters?: boolean; fixed?: Record<string, string | undefined> }) {
  const [f, setF] = useState({ event_type: "", actor_id: "", resource_id: "" });
  const [applied, setApplied] = useState(f);
  const [rows, setRows] = useState<AuditEvent[] | undefined>();
  const [next, setNext] = useState<number | null>(null);
  const [open, setOpen] = useState<AuditEvent | null>(null);
  const a = useAction();
  const fixedKey = JSON.stringify(fixed);

  const fetchPage = async (before?: number) => {
    const d = await api.get(path + qs({ ...applied, ...fixed, before_seq: before, limit: 50 }));
    const list = items<AuditEvent>(d, "events");
    return { list, next: list.length === 50 ? (d?.next_before_seq ?? list[list.length - 1]?.seq ?? null) : null };
  };

  useEffect(() => {
    setRows(undefined);
    void a.run(async () => {
      const r = await fetchPage();
      setRows(r.list);
      setNext(r.next);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, applied, fixedKey]);

  return (
    <>
      {filters ? (
        <form className="filters" onSubmit={(e) => { e.preventDefault(); setApplied(f); }}>
          <Field label="Event type"><input placeholder="user.* or org.created" value={f.event_type} onChange={(e) => setF({ ...f, event_type: e.target.value })} /></Field>
          <Field label="Actor"><input placeholder="zid:…" value={f.actor_id} onChange={(e) => setF({ ...f, actor_id: e.target.value })} /></Field>
          <Field label="Resource"><input placeholder="zid:…" value={f.resource_id} onChange={(e) => setF({ ...f, resource_id: e.target.value })} /></Field>
          <Button type="submit">Filter</Button>
        </form>
      ) : null}
      <ErrorText error={a.error} />
      <Card flush>
        <Table rows={rows} rowKey={(e) => e.id} empty="No events." cols={[
          { h: "When", c: (e) => <Time at={e.created_at} /> },
          { h: "Event", c: (e) => <Badge tone={tone(e.event_type)}>{e.event_type}</Badge> },
          { h: "Actor", c: (e) => (e.actor_id ? <Id id={e.actor_id} /> : <span className="muted">{e.actor_type}</span>) },
          { h: "Resource", c: (e) => <Id id={e.resource_id} /> },
          { h: "IP", c: (e) => <span className="small">{e.ip?.replace(/\/(32|128)$/, "") ?? "—"}</span> },
          { h: "", cls: "right", c: (e) => <Button small kind="link" onClick={() => setOpen(e)}>Details</Button> },
        ]} />
      </Card>
      {next !== null && rows ? (
        <div className="row" style={{ justifyContent: "center", marginTop: 12 }}>
          <Button busy={a.busy} onClick={() => void a.run(async () => {
            const r = await fetchPage(next);
            setRows([...(rows ?? []), ...r.list]);
            setNext(r.next);
          })}>Load more</Button>
        </div>
      ) : null}
      {open ? (
        <Modal title={open.event_type} onClose={() => setOpen(null)} wide>
          <pre className="json">{JSON.stringify(open, null, 2)}</pre>
        </Modal>
      ) : null}
    </>
  );
}
