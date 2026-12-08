import { describe, expect, it } from "vitest";
import type { Finding, Host, TrendDay } from "./api";
import { browserLegShare, connKind, countBySeverity, fmtPct, groupFindings, pqcShare, siteStatus, timeAgo, worstSeverityByHost } from "./format";

const host = (over: Partial<Host> = {}): Host => ({
  host: "a.test", connections: 1, failures: 0, last_seen: "2026-11-26T12:00:00Z",
  latest_outcome: "ok", latest_classification: "hybrid-pqc", latest_group: "X25519MLKEM768",
  latest_chain_valid: true, latest_hostname_matches: true, ...over,
});

const finding = (host: string, severity: Finding["severity"]): Finding => ({
  id: `${severity}:${host}`, severity, kind: "k", host, title: "t", detail: "d", remediation: "r", last_seen: "2026-11-26T12:00:00Z",
});

describe("siteStatus", () => {
  it("is protected for a trusted hybrid-PQC site", () => expect(siteStatus(host())).toBe("protected"));
  it("flags classical key exchange", () => expect(siteStatus(host({ latest_classification: "classical" }))).toBe("classical"));
  it("ranks an untrusted chain above the key exchange", () =>
    expect(siteStatus(host({ latest_classification: "classical", latest_chain_valid: false }))).toBe("untrusted"));
  it("treats any failed outcome as failing", () =>
    expect(siteStatus(host({ latest_outcome: "error", latest_chain_valid: false }))).toBe("failing"));
  it("keeps unknown groups separate", () => expect(siteStatus(host({ latest_classification: "unknown" }))).toBe("unknown"));
});

describe("connKind", () => {
  it("maps outcome and classification", () => {
    expect(connKind({ outcome: "ok", classification: "hybrid-pqc" })).toBe("pqc");
    expect(connKind({ outcome: "ok", classification: "classical" })).toBe("classical");
    expect(connKind({ outcome: "handshake_failed", classification: "classical" })).toBe("failed");
  });
});

describe("findings helpers", () => {
  const list = [finding("a", "high"), finding("a", "critical"), finding("b", "low"), finding("c", "high")];
  it("counts by severity", () => expect(countBySeverity(list)).toEqual({ critical: 1, high: 2, medium: 0, low: 1 }));
  it("keeps the worst severity per host", () => {
    const worst = worstSeverityByHost(list);
    expect(worst.get("a")).toBe("critical");
    expect(worst.get("b")).toBe("low");
    expect(worst.has("z")).toBe(false);
  });
});

describe("pqcShare", () => {
  const day = (d: Partial<TrendDay>): TrendDay => ({ day: "2026-11-26", hybrid_pqc: 0, classical: 0, unknown: 0, failed: 0, ...d });
  it("ignores failed connections in the denominator", () =>
    expect(pqcShare([day({ hybrid_pqc: 3, classical: 1, failed: 10 })])).toBe(0.75));
  it("is null without successful connections", () => expect(pqcShare([day({ failed: 2 })])).toBeNull());
  it("formats", () => {
    expect(fmtPct(0.756)).toBe("76%");
    expect(fmtPct(null)).toBe("–");
  });
});

describe("timeAgo", () => {
  const now = Date.parse("2026-11-26T12:00:00Z");
  it("buckets", () => {
    expect(timeAgo("2026-11-26T11:59:50Z", now)).toBe("just now");
    expect(timeAgo("2026-11-26T11:55:00Z", now)).toBe("5m ago");
    expect(timeAgo("2026-11-26T09:00:00Z", now)).toBe("3h ago");
    expect(timeAgo("2026-11-23T12:00:00Z", now)).toBe("3d ago");
  });
});

describe("groupFindings", () => {
  const f = (host: string, severity: Finding["severity"], kind: string): Finding => ({ ...finding(host, severity), id: `${kind}:${host}`, kind });
  it("groups by kind, most severe first, then most sites, with plain summaries", () => {
    const groups = groupFindings([
      f("a", "high", "quantum-vulnerable"), f("b", "high", "quantum-vulnerable"), f("c", "high", "hostname-mismatch"),
      f("d", "critical", "untrusted-certificate"), f("e", "medium", "connection-failing"),
    ]);
    expect(groups.map((g) => g.kind)).toEqual(["untrusted-certificate", "quantum-vulnerable", "hostname-mismatch", "connection-failing"]);
    expect(groups[1].hosts).toEqual(["a", "b"]);
    expect(groups[1].summary).toBe("2 sites still use classical key exchange");
    expect(groups[0].summary).toBe("1 site has an untrusted certificate");
    expect(groups[3].summary).toBe("1 site is failing to connect");
  });

  it("summarises the classical-client kind and sorts it with the low findings", () => {
    const groups = groupFindings([
      f("a", "low", "classical-client"), f("b", "low", "classical-client"), f("c", "medium", "connection-failing"),
    ]);
    expect(groups.map((g) => g.kind)).toEqual(["connection-failing", "classical-client"]);
    expect(groups[1].summary).toBe("2 sites were reached from a classical client");
    expect(groupFindings([f("a", "low", "classical-client")])[0].summary).toBe("1 site was reached from a classical client");
  });
});

describe("browserLegShare", () => {
  it("is the hybrid share of browser connections", () =>
    expect(browserLegShare({ browser_by_classification: { "hybrid-pqc": 9, classical: 1, unknown: 0 } }))
      .toEqual({ hybrid: 9, total: 10, share: 0.9 }));
  it("is null with no browser connections", () =>
    expect(browserLegShare({ browser_by_classification: { "hybrid-pqc": 0, classical: 0, unknown: 0 } }).share).toBeNull());
});
