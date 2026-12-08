import { useMemo, useState } from "react";
import { ArrowLeftRight } from "lucide-react";
import { usePoll, type Connection } from "../api";
import { connKind, fmtDateTime } from "../format";
import { PageHeader } from "../components/Shell";
import { CertLabel, EmptyState, ErrorNote, KindLabel, Panel, SearchInput, Segmented, Skeleton, cx, td, th } from "../components/ui";

type Filter = "all" | "hybrid-pqc" | "classical" | "failed";
const PAGE = 100;

export function Connections({ onOpenSite }: { onOpenSite: (host: string) => void }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(PAGE);

  const params = new URLSearchParams({ limit: String(limit) });
  if (filter === "failed") params.set("outcome", "failed");
  else if (filter !== "all") { params.set("classification", filter); params.set("outcome", "ok"); }
  const { data, error, reload } = usePoll<Connection[]>(`/api/connections?${params}`);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data ?? []).filter((c) => !q || c.host.toLowerCase().includes(q));
  }, [data, query]);

  return (
    <div className="flex flex-col lg:min-h-0 lg:flex-1">
      <PageHeader title="Connections" description="Every connection the proxy opened to a site, newest first. This is the raw log the rest of the console is built from." />
      {error && !data && <div className="mb-5"><ErrorNote error={error} onRetry={reload} /></div>}
      <Panel className="flex flex-col lg:min-h-[320px] lg:flex-[1_1_0]" bodyClassName="flex flex-col lg:min-h-0 lg:flex-1"
        title="Connection log"
        actions={
          <>
            <SearchInput label="Filter by site" placeholder="Filter by site" value={query} onChange={setQuery} />
            <Segmented label="Filter connections" value={filter} onChange={(v) => { setFilter(v); setLimit(PAGE); }}
              options={[
                { value: "all", label: "All" }, { value: "hybrid-pqc", label: "Post-quantum" },
                { value: "classical", label: "Classical" }, { value: "failed", label: "Failed" },
              ]} />
          </>
        }>
        {!data ? (
          <div className="space-y-2 p-5">{[0, 1, 2, 3, 4, 5, 6].map((i) => <Skeleton key={i} className="h-9" />)}</div>
        ) : !rows.length ? (
          <EmptyState icon={<ArrowLeftRight className="size-5" />} title={data.length ? "No connections match" : "No connections yet"}>
            {data.length ? "Try a different filter or search." : <>Set your browser's HTTPS proxy to <span className="font-mono text-[12.5px]">localhost:4443</span>. Each site you open is logged here.</>}
          </EmptyState>
        ) : (
          <>
            <div className="overflow-auto lg:min-h-0 lg:flex-1">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th className={th}>Time</th><th className={th}>Site</th><th className={th}>Key exchange</th>
                    <th className={cx(th, "hidden lg:table-cell")}>Group</th><th className={cx(th, "hidden xl:table-cell")}>Cipher suite</th>
                    <th className={cx(th, "hidden md:table-cell")}>Certificate</th><th className={cx(th, "hidden md:table-cell")}>Problem</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((c) => (
                    <tr key={c.id} className="transition-colors duration-150 hover:bg-sunken/60">
                      <td className={cx(td, "tnum whitespace-nowrap text-ink-2")}>{fmtDateTime(c.ts)}</td>
                      <td className={td}>
                        <button type="button" onClick={() => onOpenSite(c.host)} className="max-w-[260px] truncate text-left font-medium text-ink hover:text-brand-ink hover:underline">
                          {c.port === 443 ? c.host : `${c.host}:${c.port}`}
                        </button>
                      </td>
                      <td className={td}><KindLabel kind={connKind(c)} label={c.outcome === "error" ? "Couldn't connect" : c.outcome === "handshake_failed" ? "Handshake failed" : undefined} /></td>
                      <td className={cx(td, "hidden font-mono text-[12.5px] text-ink-2 lg:table-cell")}>{c.group_name ?? "–"}</td>
                      <td className={cx(td, "hidden font-mono text-[12.5px] text-ink-2 xl:table-cell")}>{c.cipher_suite ?? "–"}</td>
                      <td className={cx(td, "hidden md:table-cell")}><CertLabel ok={c.outcome === "ok"} valid={c.chain_valid} nameOk={c.hostname_matches} /></td>
                      <td className={cx(td, "hidden max-w-[320px] truncate text-ink-2 md:table-cell")} title={c.error ?? undefined}>{c.error ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <footer className="flex shrink-0 items-center justify-between border-t border-line px-5 py-3 text-[12.5px] text-ink-3">
              <span className="tnum">Showing {rows.length}{query ? ` matching of ${data.length} loaded` : ""}</span>
              {data.length >= limit && (
                <button type="button" onClick={() => setLimit((l) => Math.min(l + PAGE, 500))} disabled={limit >= 500}
                  className="inline-flex h-8 items-center rounded-lg border border-line bg-surface px-3 text-[13px] font-medium text-ink shadow-panel hover:border-line-strong disabled:opacity-50">
                  {limit >= 500 ? "Showing the newest 500" : "Load older"}
                </button>
              )}
            </footer>
          </>
        )}
      </Panel>
    </div>
  );
}
