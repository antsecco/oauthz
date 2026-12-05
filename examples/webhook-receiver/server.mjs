// Minimal oauthz Actions receiver (Node 18+, no dependencies).
//
//   OAUTHZ_SIGNING_KEY=<key shown when the target was created> node server.mjs
//
// Create two targets in the console (Actions & webhooks):
//   - "audit-sink"   type webhook  → http://<host>:3000/events
//     execution: event:user.*  (and/or event:*)
//   - "token-claims" type call     → http://<host>:3000/functions/pre_access_token
//     execution: function:pre_access_token
//
// Every request carries `Oauthz-Signature: t=<unix>,v1=<hex HMAC-SHA256(key, "t.body")>`.
// Verify it over the RAW body before trusting anything.

import { createServer } from "node:http";
import { createHmac, timingSafeEqual } from "node:crypto";

const KEY = process.env.OAUTHZ_SIGNING_KEY;
const PORT = Number(process.env.PORT ?? 3000);
const TOLERANCE_SECS = 300;
if (!KEY) {
  console.error("set OAUTHZ_SIGNING_KEY");
  process.exit(1);
}

function verify(header, raw) {
  if (!header) return false;
  let t = null;
  const sigs = [];
  for (const part of header.split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (k === "t") t = Number(v);
    if (k === "v1" && /^[0-9a-f]+$/i.test(v ?? "")) sigs.push(Buffer.from(v, "hex"));
  }
  if (!Number.isFinite(t) || sigs.length === 0) return false;
  if (Math.abs(Date.now() / 1000 - t) > TOLERANCE_SECS) return false;
  const expected = createHmac("sha256", KEY).update(`${t}.`).update(raw).digest();
  return sigs.some((s) => s.length === expected.length && timingSafeEqual(s, expected));
}

const seen = new Set(); // idempotency: deliveries are retried until a 2xx

createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks);
    if (req.method !== "POST" || !verify(req.headers["oauthz-signature"], raw)) {
      res.writeHead(401).end();
      return;
    }
    const body = JSON.parse(raw.toString("utf8"));

    if (req.url === "/events") {
      // A webhook delivery: one audit event.
      if (!seen.has(body.id)) {
        seen.add(body.id);
        console.log(`[event] ${body.created_at} ${body.event_type} actor=${body.actor_id ?? "-"} resource=${body.resource_id ?? "-"}`);
      }
      res.writeHead(204).end();
      return;
    }

    if (req.url === "/functions/pre_access_token") {
      // A synchronous call: return the (modified) claims. Protected claims
      // (iss, sub, aud, exp, iat, …) cannot be changed.
      const { claims, context } = body;
      claims["https://example.com/plan"] = "enterprise";
      // context: { client_id, grant_type, tenant_id, org_id, user }
      if (context?.org_id) claims["https://example.com/org"] = context.org_id;
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ claims }));
      return;
    }

    res.writeHead(404).end();
  });
}).listen(PORT, () => console.log(`receiver on :${PORT}`));
