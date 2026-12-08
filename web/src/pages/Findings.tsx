import { useMemo, useState } from "react";
import { ChevronDown, ShieldCheck, X } from "lucide-react";
import type { Finding, Severity } from "../api";
import { SEVERITY_LABEL, SEVERITY_ORDER, countBySeverity, timeAgo } from "../format";
import { PageHeader } from "../components/Shell";
import { EmptyState, Panel, Segmented, SeverityBadge, Skeleton, cx } from "../components/ui";

type Filter = "all" | Severity;

export function Findings({ findings, onOpenSite, kind, onClearKind }: {
  findings: Finding[] | undefined;
  onOpenSite: (host: string) => void;
  /** show only this kind of finding (set when arriving from the Overview) */
  kind?: string | null;
  onClearKind?: () => void;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const [open, setOpen] = useState<string | null>(null);
  const counts = countBySeverity((findings ?? []).filter((f) => !kind || f.kind === kind));
  const ofKind = useMemo(() => (findings ?? []).filter((f) => !kind || f.kind === kind), [findings, kind]);
  const kindTitle = kind ? (findings ?? []).find((f) => f.kind === kind)?.title ?? kind : null;
  const rows = useMemo(() => ofKind.filter((f) => filter === "all" || f.severity === filter), [ofKind, filter]);

  return (
    <div className="flex flex-col lg:min-h-0 lg:flex-1">
      <PageHeader title="Findings"
        description="Problems in each site's latest connection: untrusted certificates, quantum-vulnerable key exchange, sites the proxy can't reach, and clients that reached the proxy without post-quantum key exchange. A finding clears when the site's next connection no longer has the problem." />
      <Panel className="flex flex-col lg:min-h-[320px] lg:flex-[1_1_0]" bodyClassName="flex flex-col lg:min-h-0 lg:flex-1"
        title={findings ? `${ofKind.length} open ${ofKind.length === 1 ? "finding" : "findings"}` : "Open findings"}
        actions={
          <>
          {kindTitle && (
            <span className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-brand/25 bg-brand-soft pl-2.5 pr-1 text-[12.5px] font-medium text-brand-ink">
              {kindTitle}
              <button type="button" onClick={onClearKind} aria-label={`Show all findings, not only ${kindTitle}`}
                className="grid size-6 place-items-center rounded-md hover:bg-brand/10"><X className="size-3.5" /></button>
            </span>
          )}
          <Segmented label="Filter by severity" value={filter} onChange={(v) => { setFilter(v); setOpen(null); }}
            options={[
              { value: "all", label: "All", count: findings ? ofKind.length : undefined },
              ...SEVERITY_ORDER.map((s) => ({ value: s, label: SEVERITY_LABEL[s], count: counts[s] })),
            ]} />
          </>
        }>
        {!findings ? (
          <div className="space-y-2 p-5">{[0, 1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-12" />)}</div>
        ) : !rows.length ? (
          <EmptyState icon={<ShieldCheck className="size-5" />} title={filter === "all" ? "No open findings" : `No ${SEVERITY_LABEL[filter as Severity].toLowerCase()} findings`}>
            {filter === "all"
              ? "Every site's latest connection used post-quantum key exchange with a trusted certificate."
              : "Pick another severity to see the rest."}
          </EmptyState>
        ) : (
          <ul className="divide-y divide-line lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
            {rows.map((f) => {
              const expanded = open === f.id;
              return (
                <li key={f.id}>
                  <button type="button" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : f.id)}
                    className="grid w-full grid-cols-[96px_minmax(0,1fr)_auto] items-center gap-4 px-5 py-3 text-left transition-colors duration-150 hover:bg-sunken/60 md:grid-cols-[96px_minmax(0,1.2fr)_minmax(0,1fr)_88px_20px]">
                    <SeverityBadge severity={f.severity} />
                    <span className="min-w-0">
                      <span className="block text-[13.5px] font-medium text-ink">{f.title}</span>
                      <span className="block truncate text-[12.5px] text-ink-3 md:hidden">{f.host}</span>
                    </span>
                    <span className="hidden truncate font-mono text-[12.5px] text-ink-2 md:block">{f.host}</span>
                    <span className="tnum hidden text-right text-[12.5px] text-ink-3 md:block">{timeAgo(f.last_seen)}</span>
                    <ChevronDown className={cx("size-4 text-ink-3 transition-transform duration-200", expanded && "rotate-180")} aria-hidden="true" />
                  </button>
                  {expanded && (
                    <div className="grid gap-4 bg-sunken/40 px-5 pb-5 pt-1 md:grid-cols-[96px_minmax(0,1fr)] md:gap-4">
                      <div className="hidden md:block" />
                      <div className="max-w-[80ch] space-y-3 text-[13px]">
                        <div>
                          <p className="font-medium text-ink">What we saw</p>
                          <p className="mt-0.5 text-ink-2">{f.detail}</p>
                        </div>
                        <div>
                          <p className="font-medium text-ink">What to do</p>
                          <p className="mt-0.5 text-ink-2">{f.remediation}</p>
                        </div>
                        <button type="button" onClick={() => onOpenSite(f.host)}
                          className="inline-flex h-8 items-center rounded-lg border border-line bg-surface px-3 text-[13px] font-medium text-ink shadow-panel transition-colors hover:border-line-strong">
                          Open {f.host}
                        </button>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </div>
  );
}
