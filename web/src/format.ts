import type { Connection, Finding, Host, Severity, Summary, TrendDay } from "./api";

/** A site's overall posture, from its latest connection. Worst state wins. */
export type SiteStatus = "protected" | "classical" | "untrusted" | "failing" | "unknown";

export const STATUS_ORDER: SiteStatus[] = ["untrusted", "classical", "failing", "unknown", "protected"];

export const STATUS_LABEL: Record<SiteStatus, string> = {
  protected: "Post-quantum",
  classical: "Classical only",
  untrusted: "Untrusted certificate",
  failing: "Connection failing",
  unknown: "Unrecognised",
};

export function siteStatus(h: Pick<Host, "latest_outcome" | "latest_classification" | "latest_chain_valid">): SiteStatus {
  if (h.latest_outcome !== "ok") return "failing";
  if (!h.latest_chain_valid) return "untrusted";
  if (h.latest_classification === "classical") return "classical";
  if (h.latest_classification === "unknown") return "unknown";
  return "protected";
}

/** What one connection was: protected, classical, unrecognised, or failed. */
export type ConnKind = "pqc" | "classical" | "unknown" | "failed";

export function connKind(c: Pick<Connection, "outcome" | "classification">): ConnKind {
  if (c.outcome !== "ok") return "failed";
  if (c.classification === "hybrid-pqc") return "pqc";
  return c.classification === "classical" ? "classical" : "unknown";
}

export const KIND_LABEL: Record<ConnKind, string> = {
  pqc: "Post-quantum",
  classical: "Classical",
  unknown: "Unrecognised",
  failed: "Failed",
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];
export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) out[f.severity] += 1;
  return out;
}

/** Worst severity per host, for sorting sites by risk. */
export function worstSeverityByHost(findings: Finding[]): Map<string, Severity> {
  const out = new Map<string, Severity>();
  for (const f of findings) {
    const cur = out.get(f.host);
    if (!cur || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(cur)) out.set(f.host, f.severity);
  }
  return out;
}

/** Share of successful connections that used hybrid PQC, 0..1, or null with no data. */
export function pqcShare(days: TrendDay[]): number | null {
  let pqc = 0;
  let ok = 0;
  for (const d of days) {
    pqc += d.hybrid_pqc;
    ok += d.hybrid_pqc + d.classical + d.unknown;
  }
  return ok ? pqc / ok : null;
}

/**
 * The browser -> proxy leg, from the summary: how many connections whose browser
 * handshake succeeded used hybrid PQC. Kept apart from readiness, which is the proxy -> site leg.
 */
export function browserLegShare(s: Pick<Summary, "browser_by_classification">): { hybrid: number; total: number; share: number | null } {
  const c = s.browser_by_classification;
  const hybrid = c["hybrid-pqc"] ?? 0;
  const total = hybrid + (c.classical ?? 0) + (c.unknown ?? 0);
  return { hybrid, total, share: total ? hybrid / total : null };
}

const nf = new Intl.NumberFormat("en-US");
export const fmtInt = (n: number) => nf.format(n);

export function fmtPct(x: number | null, digits = 0): string {
  return x === null ? "–" : `${(x * 100).toFixed(digits)}%`;
}

export function timeAgo(iso: string | number, now = Date.now()): string {
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function fmtDateTime(iso: string): string {
  const d = new Date(iso);
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay
    ? d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })
    : d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}

export function fmtDay(isoDay: string): string {
  return new Date(`${isoDay}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}

/** Plain-language summary of a finding kind, given how many sites have it. */
export function findingSummary(kind: string, sites: number, fallbackTitle: string): string {
  const n = `${sites} ${sites === 1 ? "site" : "sites"}`;
  const verb = sites === 1 ? "has" : "have";
  switch (kind) {
    case "untrusted-certificate": return `${n} ${verb} an untrusted certificate`;
    case "hostname-mismatch": return `${n} ${verb} a certificate for the wrong name`;
    case "quantum-vulnerable": return `${n} still ${sites === 1 ? "uses" : "use"} classical key exchange`;
    case "connection-failing": return `${n} ${sites === 1 ? "is" : "are"} failing to connect`;
    case "unknown-group": return `${n} negotiated an unrecognised key exchange`;
    case "classical-client": return `${n} ${sites === 1 ? "was" : "were"} reached from a classical client`;
    default: return `${fallbackTitle} (${n})`;
  }
}

export interface FindingGroup {
  kind: string;
  title: string;
  severity: Severity;
  hosts: string[];
  summary: string;
}

/** One group per finding kind, most severe first, then most sites. */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const byKind = new Map<string, FindingGroup>();
  for (const f of findings) {
    let g = byKind.get(f.kind);
    if (!g) {
      g = { kind: f.kind, title: f.title, severity: f.severity, hosts: [], summary: "" };
      byKind.set(f.kind, g);
    }
    if (!g.hosts.includes(f.host)) g.hosts.push(f.host);
    if (SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(g.severity)) g.severity = f.severity;
  }
  const groups = [...byKind.values()];
  for (const g of groups) g.summary = findingSummary(g.kind, g.hosts.length, g.title);
  return groups.sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || b.hosts.length - a.hosts.length);
}
