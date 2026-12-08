import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

export type Classification = "hybrid-pqc" | "classical" | "unknown";
export type Outcome = "ok" | "handshake_failed" | "error";
export type Severity = "critical" | "high" | "medium" | "low";

export interface Connection {
  id: number;
  ts: string;
  host: string;
  port: number;
  outcome: Outcome;
  classification: Classification;
  tls_version: string | null;
  cipher_suite: string | null;
  group_name: string | null;
  cert_subject: string | null;
  cert_issuer: string | null;
  cert_not_valid_after: string | null;
  cert_signature_algorithm: string | null;
  chain_valid: boolean;
  hostname_matches: boolean;
  error: string | null;
  client_addr: string | null;
}

export interface Summary {
  total: number;
  last_24h: number;
  by_classification: Record<Classification, number>;
  by_outcome: Record<Outcome, number>;
  chain_invalid: number;
  hostname_mismatch: number;
  /** browser -> proxy leg, over connections where both legs succeeded */
  browser_by_classification: Record<Classification, number>;
  /** successful connections where both legs used hybrid PQC */
  end_to_end_hybrid: number;
}

export interface Host {
  host: string;
  connections: number;
  failures: number;
  last_seen: string;
  latest_outcome: Outcome;
  latest_classification: Classification;
  latest_group: string | null;
  latest_chain_valid: boolean;
  latest_hostname_matches: boolean | null;
  // returned by the API; the console reads them through findings for now
  latest_error?: string | null;
  latest_browser_outcome?: Outcome | null;
  latest_browser_classification?: Classification | null;
  latest_browser_group?: string | null;
  latest_browser_engine?: string | null;
  latest_browser_fallback_reason?: string | null;
}

export interface HostDetail {
  host: string;
  stats: Host | null;
  latest: Connection;
  history: Connection[];
}

export interface TrendDay {
  day: string;
  hybrid_pqc: number;
  classical: number;
  unknown: number;
  failed: number;
}

export interface Finding {
  id: string;
  severity: Severity;
  kind: string;
  host: string;
  title: string;
  detail: string;
  remediation: string;
  last_seen: string;
}

export interface Health {
  status: string;
  demo: boolean;
}

export async function getJSON<T>(url: string, signal?: AbortSignal): Promise<T> {
  // static demo build (Vercel): no backend, answer from bundled sample data.
  // The flag is replaced at build time, so normal builds drop this branch.
  if (import.meta.env.VITE_STATIC_DEMO === "1") {
    const { demoResponse } = await import("./demo/static");
    return demoResponse(url) as T;
  }
  const res = await fetch(url, { headers: { Accept: "application/json" }, signal });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

export const REFRESH_MS = 5000;

export interface Polled<T> {
  data: T | undefined;
  error: Error | undefined;
  loading: boolean;
  updatedAt: number | undefined;
  reload: () => void;
}

/** Fetch `url` now and every `REFRESH_MS`; keeps the last good data on error. */
export function usePoll<T>(url: string | null, intervalMs = REFRESH_MS): Polled<T> {
  // results are tagged with the URL that produced them, so a new query
  // (e.g. a changed filter) shows its loading state instead of stale rows
  const [state, setState] = useState<{ url: string; data?: T; error?: Error; at?: number }>();
  const [tick, setTick] = useState(0);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => {
    if (!url) return;
    const ctrl = new AbortController();
    const run = async () => {
      try {
        const next = await getJSON<T>(url, ctrl.signal);
        setState({ url, data: next, at: Date.now() });
      } catch (e) {
        if (!ctrl.signal.aborted) setState((prev) => ({ ...(prev?.url === url ? prev : { url }), error: e as Error }));
      }
      if (!ctrl.signal.aborted) timer.current = setTimeout(run, intervalMs);
    };
    run();
    return () => {
      ctrl.abort();
      clearTimeout(timer.current);
    };
  }, [url, intervalMs, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const mine = state && state.url === url ? state : undefined;
  return {
    data: mine?.data,
    error: mine?.error,
    loading: !!url && mine?.data === undefined && !mine?.error,
    updatedAt: mine?.at,
    reload,
  };
}

/** Live content-box size of an element (for charts that must fill a flexible box). */
export function useElementSize<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => {
      const r = el.getBoundingClientRect();
      setSize((s) => (Math.round(r.width) === s.width && Math.round(r.height) === s.height ? s : { width: Math.round(r.width), height: Math.round(r.height) }));
    };
    read();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  });
  return [ref, size] as const;
}
