import { useMemo } from "react";
import { ArrowRight, ChevronRight, Globe, ShieldCheck } from "lucide-react";
import { usePoll, type Finding, type Host, type Summary, type TrendDay } from "../api";
import {
  SEVERITY_LABEL, SEVERITY_ORDER, STATUS_LABEL, browserLegShare, countBySeverity, fmtInt, fmtPct,
  groupFindings, pqcShare, siteStatus, type FindingGroup, type SiteStatus,
} from "../format";
import { PageHeader } from "../components/Shell";
import { EmptyState, Panel, SeverityBadge, SeverityGlyph, Skeleton, StatusLabel, cx, td, th } from "../components/ui";

/** Readiness compares the last PERIOD days with the PERIOD days before. */
const PERIOD = 30;
const TOP_SITES = 5;

const POSTURE_ORDER: SiteStatus[] = ["protected", "classical", "untrusted", "failing", "unknown"];
const STATUS_FILL: Record<SiteStatus, string> = {
  protected: "bg-pqc",
  classical: "bg-classical",
  untrusted: "bg-untrusted",
  failing: "bg-failed",
  unknown: "bg-unknown",
};

/**
 * The Overview answers three questions, top to bottom: how much traffic is post-quantum,
 * which sites carry the traffic and what state they are in, and what needs fixing.
 * Everything is bounded (5 sites, at most 6 finding kinds), so it fits one desktop screen
 * at natural height with no inner scrolling.
 */
export function Overview({ hosts, findings, onOpenFindings, onOpenSite, onOpenSites }: {
  hosts: Host[] | undefined;
  findings: Finding[] | undefined;
  /** open the Findings page, optionally filtered to one kind of finding */
  onOpenFindings: (kind?: string) => void;
  onOpenSite: (host: string) => void;
  onOpenSites: () => void;
}) {
  const trend = usePoll<TrendDay[]>(`/api/trend?days=${PERIOD * 2}`);
  const summary = usePoll<Summary>("/api/summary");

  return (
    <div className="flex flex-col lg:min-h-0 lg:flex-1">
      <PageHeader title="Overview"
        description="How much of your traffic is protected by post-quantum key exchange, where it goes, and what to fix first." />
      <PostureStrip trend={trend.data} hosts={hosts} summary={summary.data} />
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <TopSites className="lg:col-span-7" hosts={hosts} onOpenSite={onOpenSite} onOpenSites={onOpenSites} />
        <OpenFindings className="lg:col-span-5" findings={findings} onOpenFindings={onOpenFindings} />
      </div>
    </div>
  );
}

/* ---------- posture strip ---------- */

function PostureStrip({ trend, hosts, summary }: { trend: TrendDay[] | undefined; hosts: Host[] | undefined; summary: Summary | undefined }) {
  const current = trend?.slice(-PERIOD);
  const previous = trend && trend.length >= PERIOD * 2 ? trend.slice(-PERIOD * 2, -PERIOD) : undefined;
  const share = current ? pqcShare(current) : null;
  const prevShare = previous ? pqcShare(previous) : null;
  const delta = share !== null && prevShare !== null ? (share - prevShare) * 100 : null;
  const totals = useMemo(() => {
    const t = { pqc: 0, ok: 0 };
    for (const d of current ?? []) {
      t.pqc += d.hybrid_pqc;
      t.ok += d.hybrid_pqc + d.classical + d.unknown;
    }
    return t;
  }, [current]);

  const counts = useMemo(() => {
    const c: Record<SiteStatus, number> = { protected: 0, classical: 0, untrusted: 0, failing: 0, unknown: 0 };
    for (const h of hosts ?? []) c[siteStatus(h)] += 1;
    return c;
  }, [hosts]);
  const siteTotal = hosts?.length ?? 0;

  return (
    <section aria-label="Posture"
      className="grid shrink-0 grid-cols-1 rounded-[10px] border border-line bg-surface shadow-panel lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <div className="border-b border-line px-5 py-4 lg:border-b-0 lg:border-r">
        <h2 className="text-[13px] font-medium text-ink-2">Post-quantum readiness</h2>
        {current ? (
          <div className="mt-2 flex flex-wrap items-end gap-x-5 gap-y-2">
            <div className="flex items-baseline gap-2.5">
              <p className="tnum text-[36px] font-semibold leading-none tracking-[-0.03em] text-ink">{fmtPct(share)}</p>
              {delta !== null && (
                <span className={cx("tnum text-[13px] font-medium", delta > 0.05 ? "text-ok" : delta < -0.05 ? "text-crit" : "text-ink-3")}
                  title={`Against the ${PERIOD} days before`}>
                  {delta > 0 ? "+" : ""}{delta.toFixed(1)} pts
                </span>
              )}
            </div>
            <p className="min-w-[24ch] flex-1 text-[13px] leading-snug text-ink-2">
              {totals.ok
                ? <>{fmtInt(totals.pqc)} of {fmtInt(totals.ok)} successful connections to sites in the last {PERIOD} days used <span className="font-mono text-[12.5px] text-ink">X25519MLKEM768</span>.</>
                : <>No successful connections in the last {PERIOD} days.</>}
            </p>
          </div>
        ) : (
          <div className="mt-3 flex items-end gap-4"><Skeleton className="h-9 w-24" /><Skeleton className="h-4 flex-1" /></div>
        )}
        {summary && <BrowserLegLine summary={summary} />}
      </div>

      <div className="px-5 py-4">
        <div className="flex items-baseline justify-between gap-4">
          <h2 className="text-[13px] font-medium text-ink-2">Sites by posture</h2>
          <span className="tnum text-[12.5px] text-ink-3">{hosts ? `${fmtInt(siteTotal)} ${siteTotal === 1 ? "site" : "sites"}` : ""}</span>
        </div>
        {!hosts ? (
          <div className="mt-3 space-y-3"><Skeleton className="h-2.5" /><Skeleton className="h-4 w-3/4" /></div>
        ) : !siteTotal ? (
          <p className="mt-3 text-[13px] text-ink-3">No sites yet.</p>
        ) : (
          <>
            <div className="mt-3 flex h-2.5 gap-[2px] overflow-hidden rounded-full" role="img"
              aria-label={POSTURE_ORDER.map((s) => `${STATUS_LABEL[s]}: ${counts[s]}`).join(", ")}>
              {POSTURE_ORDER.map((s) => counts[s]
                ? <div key={s} className={STATUS_FILL[s]} style={{ flexGrow: counts[s] }} title={`${STATUS_LABEL[s]}: ${counts[s]}`} />
                : null)}
            </div>
            <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5">
              {POSTURE_ORDER.map((s) => (
                <li key={s} className={cx("flex items-center gap-2 text-[13px]", counts[s] ? "text-ink-2" : "text-ink-3")}>
                  <span className={cx("size-2 rounded-sm", STATUS_FILL[s], !counts[s] && "opacity-40")} aria-hidden="true" />
                  {STATUS_LABEL[s]}
                  <span className={cx("tnum font-semibold", counts[s] ? "text-ink" : "text-ink-3")}>{counts[s]}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}

/** The browser -> proxy leg, kept apart from readiness, which is about the proxy -> site leg. */
function BrowserLegLine({ summary }: { summary: Summary }) {
  const { hybrid, total, share } = browserLegShare(summary);
  return (
    <p className="mt-3 border-t border-line pt-3 text-[12.5px] leading-snug text-ink-3">
      <span className="font-medium text-ink-2">Browser connections:</span>{" "}
      {total ? (
        <>
          <span className="tnum font-semibold text-ink">{fmtPct(share)}</span> hybrid ({fmtInt(hybrid)} of {fmtInt(total)}, all time).
          {" "}This is the browser → proxy leg; readiness above is the proxy → site leg.
        </>
      ) : <>none recorded yet. This figure covers the browser → proxy leg.</>}
    </p>
  );
}

/* ---------- most-used sites ---------- */

function TopSites({ hosts, onOpenSite, onOpenSites, className }: {
  hosts: Host[] | undefined;
  onOpenSite: (host: string) => void;
  onOpenSites: () => void;
  className?: string;
}) {
  const top = useMemo(() => [...(hosts ?? [])].sort((a, b) => b.connections - a.connections || a.host.localeCompare(b.host)).slice(0, TOP_SITES), [hosts]);
  const max = top[0]?.connections || 1;

  return (
    <Panel className={className}
      title="Most-used sites"
      description="Your top 5 by connections through the proxy, with each site's posture now."
      actions={hosts && hosts.length > 0 && (
        <button type="button" onClick={onOpenSites}
          className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-[13px] font-medium text-brand-ink hover:bg-sunken">
          All {fmtInt(hosts.length)} sites <ArrowRight className="size-3.5" aria-hidden="true" />
        </button>
      )}>
      {!hosts ? (
        <div className="space-y-2 p-5">{[0, 1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-9" />)}</div>
      ) : !top.length ? (
        <EmptyState icon={<Globe className="size-5" />} title="No sites yet">
          Set your browser's HTTPS proxy to <span className="font-mono text-[12.5px]">localhost:4443</span> and the sites you visit most appear here.
        </EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full table-fixed border-collapse">
            <thead>
              <tr>
                <th className={cx(th, "w-12 text-right")}><span className="sr-only">Rank</span>#</th>
                <th className={th}>Site</th>
                <th className={cx(th, "hidden w-[30%] sm:table-cell")}>Connections</th>
                <th className={cx(th, "w-[170px] xl:w-[190px]")}>Posture</th>
              </tr>
            </thead>
            <tbody>
              {top.map((h, i) => (
                <tr key={h.host} tabIndex={0} onClick={() => onOpenSite(h.host)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpenSite(h.host); } }}
                  className="cursor-pointer transition-colors duration-150 last:[&>td]:border-b-0 hover:bg-sunken/60 focus-visible:bg-sunken/60">
                  <td className={cx(td, "tnum text-right text-[12.5px] text-ink-3")}>{i + 1}</td>
                  <td className={cx(td, "py-1.5")}>
                    <span className="block truncate font-medium text-ink">{h.host}</span>
                    <span className="block truncate font-mono text-[11.5px] text-ink-3">{h.latest_group ?? "no key exchange recorded"}</span>
                  </td>
                  <td className={cx(td, "hidden sm:table-cell")}>
                    <div className="flex items-center gap-3">
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-sunken" aria-hidden="true">
                        <div className="h-full rounded-full bg-m3" style={{ width: `${Math.max(3, (h.connections / max) * 100)}%` }} />
                      </div>
                      <span className="tnum w-10 text-right text-ink-2">{fmtInt(h.connections)}</span>
                    </div>
                  </td>
                  <td className={cx(td, "overflow-hidden")}><StatusLabel status={siteStatus(h)} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/* ---------- open findings ---------- */

function OpenFindings({ findings, onOpenFindings, className }: {
  findings: Finding[] | undefined;
  onOpenFindings: (kind?: string) => void;
  className?: string;
}) {
  const groups = useMemo(() => groupFindings(findings ?? []), [findings]);
  const sev = countBySeverity(findings ?? []);
  const tone = (s: keyof typeof sev) => !sev[s] ? "text-ink-3" : s === "critical" ? "text-crit" : s === "high" ? "text-high" : s === "medium" ? "text-med" : "text-low";

  return (
    <Panel className={className}
      title="Open findings"
      description="Grouped by problem. Select one to see the sites it affects."
      actions={findings && findings.length > 0 && (
        <button type="button" onClick={() => onOpenFindings()}
          className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 text-[13px] font-medium text-brand-ink hover:bg-sunken">
          Review all <ArrowRight className="size-3.5" aria-hidden="true" />
        </button>
      )}>
      {!findings ? (
        <div className="space-y-3 p-5">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-14" />)}</div>
      ) : (
        <>
          <dl className="grid shrink-0 grid-cols-4 divide-x divide-line border-b border-line">
            {SEVERITY_ORDER.map((s) => (
              <div key={s} className="px-4 py-2.5 first:pl-5">
                <dt className={cx("flex items-center gap-1.5 text-[12.5px]", tone(s))}><SeverityGlyph severity={s} />{SEVERITY_LABEL[s]}</dt>
                <dd className={cx("tnum mt-1 text-[20px] font-semibold leading-none tracking-[-0.02em]", sev[s] ? "text-ink" : "text-ink-3")}>{sev[s]}</dd>
              </div>
            ))}
          </dl>
          {!groups.length ? (
            <EmptyState icon={<ShieldCheck className="size-5" />} title="Nothing needs attention">
              Every site's latest connection used post-quantum key exchange with a trusted certificate.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-line">
              {groups.map((g) => <FindingGroupRow key={g.kind} group={g} onOpen={() => onOpenFindings(g.kind)} />)}
            </ul>
          )}
        </>
      )}
    </Panel>
  );
}

function FindingGroupRow({ group, onOpen }: { group: FindingGroup; onOpen: () => void }) {
  const shown = group.hosts.slice(0, 3);
  const rest = group.hosts.length - shown.length;
  return (
    <li>
      <button type="button" onClick={onOpen}
        className="group flex w-full items-start gap-3 px-5 py-3 text-left transition-colors duration-150 hover:bg-sunken/60 focus-visible:bg-sunken/60">
        <span className="min-w-0 flex-1">
          <span className="block text-[13.5px] font-medium leading-snug text-ink">{group.summary}</span>
          <span className="mt-1 block truncate text-[12.5px] text-ink-3">
            {shown.join(", ")}{rest > 0 ? ` and ${rest} more` : ""}
          </span>
        </span>
        <SeverityBadge severity={group.severity} />
        <ChevronRight className="mt-0.5 size-4 shrink-0 text-ink-3 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
      </button>
    </li>
  );
}
