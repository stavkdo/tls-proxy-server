import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import App from "./App";
import type { Connection, Finding, Host, HostDetail, Summary, TrendDay } from "./api";

const NOW = new Date().toISOString();

const hosts: Host[] = [
  { host: "cloudflare.com", connections: 12, failures: 0, last_seen: NOW, latest_outcome: "ok", latest_classification: "hybrid-pqc",
    latest_group: "X25519MLKEM768", latest_chain_valid: true, latest_hostname_matches: true },
  { host: "github.com", connections: 7, failures: 0, last_seen: NOW, latest_outcome: "ok", latest_classification: "classical",
    latest_group: "x25519", latest_chain_valid: true, latest_hostname_matches: true },
  { host: "self-signed.badssl.com", connections: 1, failures: 0, last_seen: NOW, latest_outcome: "ok", latest_classification: "classical",
    latest_group: "x25519", latest_chain_valid: false, latest_hostname_matches: true },
];

const findings: Finding[] = [
  { id: "untrusted-certificate:self-signed.badssl.com", severity: "critical", kind: "untrusted-certificate", host: "self-signed.badssl.com",
    title: "Untrusted certificate", detail: "Chain failed validation.", remediation: "Don't send sensitive data.", last_seen: NOW },
  { id: "quantum-vulnerable:github.com", severity: "high", kind: "quantum-vulnerable", host: "github.com",
    title: "Quantum-vulnerable key exchange", detail: "Negotiated x25519 only.", remediation: "Avoid long-lived secrets.", last_seen: NOW },
];

const trend: TrendDay[] = Array.from({ length: 60 }, (_, i) => ({
  day: new Date(Date.now() - (59 - i) * 86_400_000).toISOString().slice(0, 10),
  hybrid_pqc: i < 30 ? 5 : 8, classical: 2, unknown: 0, failed: 1,
}));

const summary: Summary = {
  total: 120, last_24h: 10, by_classification: { "hybrid-pqc": 80, classical: 20, unknown: 0 },
  by_outcome: { ok: 100, handshake_failed: 15, error: 5 }, chain_invalid: 1, hostname_mismatch: 0,
  browser_by_classification: { "hybrid-pqc": 95, classical: 5, unknown: 0 }, end_to_end_hybrid: 76,
};

const conn = (over: Partial<Connection>): Connection => ({
  id: 1, ts: NOW, host: "github.com", port: 443, outcome: "ok", classification: "classical", tls_version: "TLS1.3",
  cipher_suite: "TLS_AES_256_GCM_SHA384", group_name: "x25519", cert_subject: "CN=github.com", cert_issuer: "CN=Test CA",
  cert_not_valid_after: null, cert_signature_algorithm: null, chain_valid: true, hostname_matches: true, error: null, client_addr: null,
  ...over,
});

let requested: string[] = [];

function mockApi(overrides: Record<string, unknown> = {}) {
  requested = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    requested.push(url);
    const path = url.split("?")[0];
    const routes: Record<string, unknown> = {
      "/healthz": { status: "ok", demo: true },
      "/api/hosts": hosts,
      "/api/findings": findings,
      "/api/trend": trend,
      "/api/summary": summary,
      "/api/connections": [conn({ id: 2 }), conn({ id: 1, host: "down.test", outcome: "error", classification: "unknown", group_name: null, error: "TimeoutError: timed out" })],
      "/api/hosts/github.com": { host: "github.com", stats: hosts[1], latest: conn({}), history: [conn({})] } satisfies HostDetail,
      ...overrides,
    };
    if (!(path in routes)) return new Response("not found", { status: 404 });
    const body = routes[path];
    if (body instanceof Response) return body;
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  }));
}

beforeEach(() => { window.location.hash = ""; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Overview", () => {
  it("shows readiness, the most-used sites and grouped findings", async () => {
    mockApi();
    render(<App />);

    expect(await screen.findByText(/Sample data\./)).toBeInTheDocument();
    // last 30 days: 8 PQC of 10 successful per day -> 80%, previous 30 days 5/7 -> 71.4%
    expect(await screen.findByText("80%")).toBeInTheDocument();
    expect(screen.getByText("+8.6 pts")).toBeInTheDocument();
    expect(requested).toContain("/api/trend?days=60");
    expect(screen.queryByRole("heading", { name: "Readiness over time" })).not.toBeInTheDocument();

    // ranked by connections: cloudflare (12), github (7), self-signed (1)
    const top = screen.getByRole("heading", { name: "Most-used sites" }).closest("section")!;
    const siteRows = within(top).getAllByRole("row").slice(1);
    expect(siteRows.map((r) => within(r).getAllByRole("cell")[1].textContent)).toEqual([
      "cloudflare.comX25519MLKEM768", "github.comx25519", "self-signed.badssl.comx25519"]);
    expect(siteRows[2]).toHaveTextContent("Untrusted certificate");

    const open = screen.getByRole("heading", { name: "Open findings" }).closest("section")!;
    const rows = within(open).getAllByRole("button").filter((b) => b.textContent?.includes("site"));
    expect(rows[0]).toHaveTextContent("1 site has an untrusted certificate");
    expect(rows[1]).toHaveTextContent("1 site still uses classical key exchange");
    expect(rows[1]).toHaveTextContent("github.com");
  });

  it("shows the browser -> proxy leg as its own figure, apart from readiness", async () => {
    mockApi();
    render(<App />);
    expect(await screen.findByText("95%")).toBeInTheDocument();
    const line = screen.getByText("95%").closest("p")!;
    expect(line).toHaveTextContent("Browser connections: 95% hybrid (95 of 100, all time).");
    expect(line).toHaveTextContent("browser → proxy leg; readiness above is the proxy → site leg");
    // readiness itself is unchanged: still the proxy -> site figure from the trend
    expect(screen.getByText("80%")).toBeInTheDocument();
  });

  it("says so when no browser connections are recorded, and lists classical-client findings", async () => {
    mockApi({
      "/api/summary": { ...summary, browser_by_classification: { "hybrid-pqc": 0, classical: 0, unknown: 0 } },
      "/api/findings": [...findings, { id: "classical-client:cloudflare.com", severity: "low", kind: "classical-client",
        host: "cloudflare.com", title: "Classical client connection", detail: "Used x25519.", remediation: "Use a current browser.", last_seen: NOW }],
    });
    render(<App />);
    expect(await screen.findByText(/none recorded yet/)).toBeInTheDocument();
    const open = screen.getByRole("heading", { name: "Open findings" }).closest("section")!;
    expect(await within(open).findByText("1 site was reached from a classical client")).toBeInTheDocument();
  });

  it("opens a site sheet from the most-used sites", async () => {
    mockApi();
    render(<App />);
    const top = (await screen.findByRole("heading", { name: "Most-used sites" })).closest("section")!;
    fireEvent.click(await within(top).findByText("github.com"));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: "github.com" })).toBeInTheDocument();
  });

  it("opens Findings filtered to the chosen problem type, and the filter can be cleared", async () => {
    mockApi();
    render(<App />);
    const open = (await screen.findByRole("heading", { name: "Open findings" })).closest("section")!;
    fireEvent.click(await within(open).findByText("1 site still uses classical key exchange"));

    expect(await screen.findByText("1 open finding")).toBeInTheDocument();
    expect(window.location.hash).toBe("#/findings?kind=quantum-vulnerable");
    expect(screen.queryByText("Untrusted certificate", { selector: "span.block" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Show all findings/ }));
    expect(await screen.findByText("2 open findings")).toBeInTheDocument();
  });

  it("shows an actionable error when the API is down", async () => {
    mockApi({ "/api/hosts": new Response("boom", { status: 500 }), "/api/findings": new Response("boom", { status: 500 }) });
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Can't reach the dashboard API");
  });
});

describe("navigation and details", () => {
  it("filters findings by severity", async () => {
    mockApi();
    window.location.hash = "#/findings";
    render(<App />);
    expect(await screen.findByText("2 open findings")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: /Critical/ }));
    expect(screen.queryByText("Quantum-vulnerable key exchange")).not.toBeInTheDocument();
    expect(screen.getByText("Untrusted certificate")).toBeInTheDocument();
  });

  it("opens the site sheet from the sites table and closes it with Escape", async () => {
    mockApi();
    window.location.hash = "#/sites";
    render(<App />);
    fireEvent.click(await screen.findByText("github.com"));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: "github.com" })).toBeInTheDocument();
    expect(await within(dialog).findByText("What to do:", { exact: false })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("passes the outcome filter to the connections API", async () => {
    mockApi();
    window.location.hash = "#/connections";
    render(<App />);
    expect(await screen.findByText("TimeoutError: timed out")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: "Failed" }));
    await waitFor(() => expect(requested.some((u) => u.includes("/api/connections?") && u.includes("outcome=failed"))).toBe(true));
  });

  it("renders untrusted network strings as text, not HTML", async () => {
    mockApi({ "/api/findings": [{ ...findings[0], host: "<img src=x onerror=alert(1)>" }] });
    window.location.hash = "#/findings";
    render(<App />);
    // rendered (twice: the row has a narrow-screen and a wide-screen slot), never parsed
    expect((await screen.findAllByText("<img src=x onerror=alert(1)>")).length).toBeGreaterThan(0);
    expect(document.querySelector('img[src="x"]')).toBeNull();
  });
});
