import { describe, expect, it } from "vitest";
import { demoResponse } from "./static";
import type { Connection, HostDetail, TrendDay } from "../api";

describe("static demo responder", () => {
  it("serves health in demo mode", () => {
    expect(demoResponse("/healthz")).toMatchObject({ demo: true });
  });

  it("shifts data so the newest connection is recent", () => {
    const [latest] = demoResponse("/api/connections?limit=1") as Connection[];
    expect(Date.now() - Date.parse(latest.ts)).toBeLessThan(2 * 86_400_000);
  });

  it("applies connection filters", () => {
    const failed = demoResponse("/api/connections?limit=500&outcome=failed") as Connection[];
    expect(failed.length).toBeGreaterThan(0);
    expect(failed.every((c) => c.outcome !== "ok")).toBe(true);
    const pqc = demoResponse("/api/connections?limit=100&classification=hybrid-pqc&outcome=ok") as Connection[];
    expect(pqc).toHaveLength(100);
    expect(pqc.every((c) => c.classification === "hybrid-pqc" && c.outcome === "ok")).toBe(true);
  });

  it("returns the requested trend window ending today", () => {
    const trend = demoResponse("/api/trend?days=60") as TrendDay[];
    expect(trend).toHaveLength(60);
    expect(trend.at(-1)!.day).toBe(new Date().toISOString().slice(0, 10));
  });

  it("builds host detail and 404s unknown hosts", () => {
    const d = demoResponse("/api/hosts/github.com") as HostDetail;
    expect(d.latest.host).toBe("github.com");
    expect(d.history.length).toBeGreaterThan(0);
    expect(() => demoResponse("/api/hosts/nope.example")).toThrow(/404/);
  });
});
