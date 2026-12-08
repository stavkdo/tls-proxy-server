// Backend-less responder for the static demo build (`npm run build:demo`).
// Answers the dashboard's API calls from a snapshot of demo.py's synthetic
// data (regenerate with `python web/scripts/snapshot_demo.py`). Timestamps
// are shifted so the snapshot always looks like it was taken just now.
import type { Connection, Finding, Health, Host, Summary, TrendDay } from "../api";
import raw from "./snapshot.json";

interface Snapshot {
  generated_at: string;
  health: Health;
  summary: Summary;
  trend: TrendDay[];
  findings: Finding[];
  hosts: Host[];
  connections: Connection[];
}

const HISTORY_LIMIT = 50;
const MAX_LIMIT = 500;
const MAX_TREND_DAYS = 90;

const ISO_TS = /^\d{4}-\d{2}-\d{2}T/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

function shiftAll<T>(value: T, ms: number, dayMs: number): T {
  if (typeof value === "string") {
    if (ISO_TS.test(value)) return new Date(Date.parse(value) + ms).toISOString() as T;
    if (DAY.test(value)) return new Date(Date.parse(value) + dayMs).toISOString().slice(0, 10) as T;
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => shiftAll(v, ms, dayMs)) as T;
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shiftAll(v, ms, dayMs)])) as T;
  }
  return value;
}

const snapshotRaw = raw as unknown as Snapshot;
const generated = Date.parse(snapshotRaw.generated_at);
const offsetMs = Math.max(0, Date.now() - generated);
// trend buckets move by whole UTC days so they stay aligned with the timestamps
const dayOf = (t: number) => Math.floor(t / 86_400_000);
const offsetDays = (dayOf(generated + offsetMs) - dayOf(generated)) * 86_400_000;
const data = shiftAll(snapshotRaw, offsetMs, offsetDays);

function connections(params: URLSearchParams): Connection[] {
  const limit = Math.min(Number(params.get("limit") ?? 50) || 50, MAX_LIMIT);
  const offset = Number(params.get("offset") ?? 0) || 0;
  const cls = params.get("classification");
  const host = params.get("host");
  const outcome = params.get("outcome");
  return data.connections
    .filter((c) => !cls || c.classification === cls)
    .filter((c) => !host || c.host === host)
    .filter((c) => !outcome || (outcome === "failed" ? c.outcome !== "ok" : c.outcome === outcome))
    .slice(offset, offset + limit);
}

class NotFound extends Error {}

export function demoResponse(url: string): unknown {
  const u = new URL(url, "http://demo.local");
  const path = u.pathname;
  if (path === "/healthz") return data.health;
  if (path === "/api/summary") return data.summary;
  if (path === "/api/findings") return data.findings;
  if (path === "/api/hosts") return data.hosts;
  if (path === "/api/connections") return connections(u.searchParams);
  if (path === "/api/trend") {
    const days = Math.max(1, Math.min(Number(u.searchParams.get("days") ?? 30) || 30, MAX_TREND_DAYS));
    return data.trend.slice(-days);
  }
  if (path.startsWith("/api/hosts/")) {
    const host = decodeURIComponent(path.slice("/api/hosts/".length));
    const history = data.connections.filter((c) => c.host === host).slice(0, HISTORY_LIMIT);
    if (!history.length) throw new NotFound(`${url} returned HTTP 404`);
    return { host, stats: data.hosts.find((h) => h.host === host) ?? null, latest: history[0], history };
  }
  throw new NotFound(`${url} returned HTTP 404`);
}
