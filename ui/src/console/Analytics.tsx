import { useState } from "react";
import { api } from "../lib/api";
import { useMe } from "../lib/me";
import { Card, ErrorText, PageHead, useLoad } from "../components/ui";

type Stats = {
  from: string;
  to: string;
  totals: {
    succeeded: number;
    failed: number;
    success_rate: number | null;
    mfa_sign_ins: number;
    mfa_rate: number | null;
    users: number;
    mfa_users: number;
    mfa_adoption: number | null;
    step_ups: number;
  };
  methods: Record<string, number>;
  failure_reasons: Record<string, number>;
  daily: { date: string; succeeded: number; failed: number }[];
};

const WINDOWS = [7, 30, 90];

const METHOD_NAMES: Record<string, string> = {
  pwd: "Password",
  hwk: "Passkey",
  otp: "Authenticator app",
  email: "Email code",
  sms: "SMS code",
  kba: "Recovery code",
  fed: "Identity provider",
};

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

const pct = (r: number | null) => (r === null ? "—" : `${Math.round(r * 1000) / 10}%`);

export function AnalyticsPage() {
  const { me } = useMe();
  const tenantWide = me.permissions.audit || me.permissions.tenant_admin;
  const [days, setDays] = useState(30);
  const s = useLoad<Stats | null>(() => (tenantWide ? api.get(`/api/v1/analytics/sign-ins?days=${days}`) : Promise.resolve(null)), [days, tenantWide]);
  const t = s.data?.totals;
  return (
    <>
      <PageHead
        title="Sign-in analytics"
        sub="Sign-ins, failures and MFA use, counted from the audit log. Step-up re-authentications are counted separately."
        actions={
          tenantWide ? (
            <label className="row small">
              Window
              <select aria-label="Window" value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {WINDOWS.map((d) => <option key={d} value={d}>Last {d} days</option>)}
              </select>
            </label>
          ) : null
        }
      />
      {!tenantWide ? <p className="muted">Sign-in analytics need permission to view the tenant's audit log.</p> : null}
      <ErrorText error={s.error} />
      {tenantWide && s.loading && !s.data ? <p className="muted">Loading…</p> : null}
      {s.data && t ? (
        <>
          <div className="tiles">
            <Card><div className="muted small">Sign-ins</div><div className="stat">{t.succeeded}</div><div className="muted small">{plural(t.users, "user", "users")} · {plural(t.step_ups, "step-up", "step-ups")}</div></Card>
            <Card><div className="muted small">Success rate</div><div className="stat">{pct(t.success_rate)}</div><div className="muted small">{plural(t.failed, "failed attempt", "failed attempts")}</div></Card>
            <Card><div className="muted small">MFA adoption</div><div className="stat">{pct(t.mfa_adoption)}</div><div className="muted small">{t.mfa_users} of {plural(t.users, "user", "users")} used a second factor</div></Card>
            <Card><div className="muted small">Sign-ins with MFA</div><div className="stat">{pct(t.mfa_rate)}</div><div className="muted small">{t.mfa_sign_ins} of {t.succeeded}</div></Card>
          </div>
          <Card title="Daily sign-ins">
            <DailyChart daily={s.data.daily} />
          </Card>
          <div className="grid2" style={{ marginTop: 14 }}>
            <Card title="Methods" flush>
              <Breakdown rows={s.data.methods} label="Method" names={METHOD_NAMES} total={t.succeeded} empty="No sign-ins in this window." />
            </Card>
            <Card title="Failure reasons" flush>
              <Breakdown rows={s.data.failure_reasons} label="Reason" total={t.failed} empty="No failed sign-ins in this window." />
            </Card>
          </div>
        </>
      ) : null}
    </>
  );
}

function Breakdown({ rows, label, names, total, empty }: { rows: Record<string, number>; label: string; names?: Record<string, string>; total: number; empty: string }) {
  const entries = Object.entries(rows).toSorted((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (!entries.length) return <p className="muted" style={{ padding: "0 16px" }}>{empty}</p>;
  return (
    <table>
      <thead><tr><th>{label}</th><th style={{ textAlign: "right" }}>Count</th><th style={{ textAlign: "right" }}>Share</th></tr></thead>
      <tbody>
        {entries.map(([k, n]) => (
          <tr key={k}>
            <td>{names?.[k] ?? k.replace(/_/g, " ")} {names?.[k] ? <code className="muted small">{k}</code> : null}</td>
            <td style={{ textAlign: "right" }}>{n}</td>
            <td style={{ textAlign: "right" }}>{pct(total ? n / total : null)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const H = 160;
const GAP = 2;

function DailyChart({ daily }: { daily: Stats["daily"] }) {
  const [table, setTable] = useState(false);
  const max = Math.max(1, ...daily.map((d) => d.succeeded + d.failed));
  const n = daily.length;
  const W = Math.max(280, n * 14);
  const slot = W / n;
  const bar = Math.max(2, slot - GAP);
  // The gap between a day's two segments comes out of the scale, so the
  // tallest day still fits.
  const y = (v: number) => (v / max) * (H - GAP);
  return (
    <div>
      <div className="row between small" style={{ marginBottom: 8 }}>
        <div className="row" aria-hidden="true">
          <span className="row"><span className="swatch swatch-ok" /> Succeeded</span>
          <span className="row"><span className="swatch swatch-fail" /> Failed</span>
        </div>
        <button type="button" className="btn small" onClick={() => setTable(!table)}>{table ? "Show chart" : "Show table"}</button>
      </div>
      {table ? (
        <table>
          <thead><tr><th>Date</th><th style={{ textAlign: "right" }}>Succeeded</th><th style={{ textAlign: "right" }}>Failed</th></tr></thead>
          <tbody>
            {daily.map((d) => (
              <tr key={d.date}><td>{d.date}</td><td style={{ textAlign: "right" }}>{d.succeeded}</td><td style={{ textAlign: "right" }}>{d.failed}</td></tr>
            ))}
          </tbody>
        </table>
      ) : (
        <>
          <svg className="daily-chart" role="img" aria-label={`Sign-ins per day, ${daily[0]?.date} to ${daily[n - 1]?.date}`} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" width="100%" height={H}>
            <line x1={0} x2={W} y1={H} y2={H} className="axis" />
            {daily.map((d, i) => {
              const ok = y(d.succeeded);
              const fail = y(d.failed);
              const x = i * slot + GAP / 2;
              return (
                <g key={d.date} className="day">
                  <title>{`${d.date}: ${d.succeeded} succeeded, ${d.failed} failed`}</title>
                  <rect x={i * slot} y={0} width={slot} height={H} fill="transparent" />
                  {ok > 0 ? <rect className="ok" x={x} y={H - ok} width={bar} height={ok} rx={Math.min(4, bar / 2)} /> : null}
                  {fail > 0 ? <rect className="fail" x={x} y={H - ok - fail - (ok > 0 ? GAP : 0)} width={bar} height={fail} rx={Math.min(4, bar / 2)} /> : null}
                </g>
              );
            })}
          </svg>
          <div className="row between muted small"><span>{daily[0]?.date}</span><span>peak {max} a day</span><span>{daily[n - 1]?.date}</span></div>
        </>
      )}
    </div>
  );
}
