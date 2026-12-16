import { createHmac, timingSafeEqual } from "node:crypto";

export interface IncidentWebhookPayload {
  event: "incident.report.updated";
  incident_id: string;
  application_id: string | null;
  status: string;
  phase: string;
  severity: string;
  generated_at: string;
  workflow_id: string | null;
  fingerprint: string | null;
  occurrence_count: number;
}

/**
 * Verify an Incident Platform webhook.
 *
 * @param rawBody   The exact request body bytes/string as received.
 * @param timestamp The X-Incident-Timestamp header.
 * @param signature The X-Incident-Signature header ("sha256=<hex>").
 * @param maxAgeSeconds Reject deliveries older than this (default 300).
 */
export function verifyWebhookSignature(
  secret: string,
  rawBody: string | Uint8Array,
  timestamp: string,
  signature: string,
  maxAgeSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  const sent = Number(timestamp);
  if (!Number.isFinite(sent) || Math.abs(nowSeconds - sent) > maxAgeSeconds) return false;
  const body = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
  const expected = `sha256=${createHmac("sha256", secret).update(`${timestamp}.`).update(body).digest("hex")}`;
  const a = Buffer.from(expected);
  const b = Buffer.from(signature || "");
  return a.length === b.length && timingSafeEqual(a, b);
}
