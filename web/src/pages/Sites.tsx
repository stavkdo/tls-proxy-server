import { useMemo, useState } from "react";
import { Globe } from "lucide-react";
import type { Finding, Host } from "../api";
import { STATUS_ORDER, fmtInt, siteStatus, timeAgo, worstSeverityByHost } from "../format";
import { PageHeader } from "../components/Shell";
import { CertLabel, EmptyState, Panel, SearchInput, Segmented, SeverityBadge, Skeleton, StatusLabel, cx, td, th } from "../components/ui";

type Filter = "all" | "risk" | "protected";

export function Sites({ hosts, findings, onOpenSite }: {
  hosts: Host[] | undefined;
  findings: Finding[] | undefined;
  onOpenSite: (host: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const worst = useMemo(() => worstSeverityByHost(findings ?? []), [findings]);

  const all = hosts ?? [];
  const atRisk = all.filter((h) => worst.has(h.host)).length;
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return all
      .filter((h) => !q || h.host.toLowerCase().includes(q))
      .filter((h) => filter === "all" || (filter === "risk" ? worst.has(h.host) : siteStatus(h) === "protected"))
      .sort((a, b) => STATUS_ORDER.indexOf(siteStatus(a)) - STATUS_ORDER.indexOf(siteStatus(b)) || b.connections - a.connections);
  }, [all, query, filter, worst]);

  return (
    <div className="flex flex-col lg:min-h-0 lg:flex-1">
      <PageHeader title="Sites" description="Every site reached through the proxy, judged by its most recent connection." />
      <Panel className="flex flex-col lg:min-h-[320px] lg:flex-[1_1_0]" bodyClassName="flex flex-col lg:min-h-0 lg:flex-1"
        title={hosts ? `${fmtInt(all.length)} sites` : "Sites"}
        actions={
          <>
            <SearchInput label="Search sites" placeholder="Search sites" value={query} onChange={setQuery} />
            <Segmented label="Filter sites" value={filter} onChange={setFilter}
              options={[
                { value: "all", label: "All", count: hosts ? all.length : undefined },
                { value: "risk", label: "At risk", count: hosts ? atRisk : undefined },
                { value: "protected", label: "Post-quantum", count: hosts ? all.length - atRisk : undefined },
              ]} />
          </>
        }>
        {!hosts ? (
          <div className="space-y-2 p-5">{[0, 1, 2, 3, 4, 5].map((i) => <Skeleton key={i} className="h-9" />)}</div>
        ) : !rows.length ? (
          <EmptyState icon={<Globe className="size-5" />} title={all.length ? "No sites match" : "No sites yet"}>
            {all.length ? "Try a different search or filter." : <>Browse through the proxy on <span className="font-mono text-[12.5px]">localhost:4443</span> and each site appears here after its first connection.</>}
          </EmptyState>
        ) : (
          <div className="overflow-auto lg:min-h-0 lg:flex-1">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className={th}>Site</th><th className={th}>Posture</th><th className={cx(th, "hidden lg:table-cell")}>Group</th>
                  <th className={cx(th, "hidden md:table-cell")}>Certificate</th><th className={th}>Top finding</th>
                  <th className={cx(th, "text-right")}>Connections</th><th className={cx(th, "hidden text-right sm:table-cell")}>Failed</th>
                  <th className={cx(th, "text-right")}>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((h) => (
                  <tr key={h.host} tabIndex={0} onClick={() => onOpenSite(h.host)}
                    onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpenSite(h.host); } }}
                    className="cursor-pointer transition-colors duration-150 last:[&>td]:border-b-0 hover:bg-sunken/60 focus-visible:bg-sunken/60">
                    <td className={cx(td, "max-w-[280px] truncate font-medium text-ink")}>{h.host}</td>
                    <td className={td}><StatusLabel status={siteStatus(h)} /></td>
                    <td className={cx(td, "hidden font-mono text-[12.5px] text-ink-2 lg:table-cell")}>{h.latest_group ?? "–"}</td>
                    <td className={cx(td, "hidden md:table-cell")}><CertLabel ok={h.latest_outcome === "ok"} valid={h.latest_chain_valid} nameOk={h.latest_hostname_matches} /></td>
                    <td className={td}>{worst.has(h.host) ? <SeverityBadge severity={worst.get(h.host)!} /> : <span className="text-[13px] text-ink-3">None</span>}</td>
                    <td className={cx(td, "tnum text-right text-ink-2")}>{fmtInt(h.connections)}</td>
                    <td className={cx(td, "tnum hidden text-right sm:table-cell", h.failures ? "text-crit" : "text-ink-3")}>{fmtInt(h.failures)}</td>
                    <td className={cx(td, "tnum text-right text-ink-3")}>{timeAgo(h.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
