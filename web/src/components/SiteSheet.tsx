import { useEffect, useRef } from "react";
import { X } from "lucide-react";
import { usePoll, type Finding, type HostDetail } from "../api";
import { connKind, fmtDateTime, fmtInt, siteStatus, timeAgo } from "../format";
import { CertLabel, KindMark, SeverityBadge, Skeleton, StatusLabel, cx } from "./ui";

export function SiteSheet({ host, findings, onClose }: { host: string | null; findings: Finding[]; onClose: () => void }) {
  const { data, error } = usePoll<HostDetail>(host ? `/api/hosts/${encodeURIComponent(host)}` : null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef<Element | null>(null);

  useEffect(() => {
    if (!host) return;
    returnFocus.current = document.activeElement;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      (returnFocus.current as HTMLElement | null)?.focus?.();
    };
  }, [host, onClose]);

  if (!host) return null;
  const siteFindings = findings.filter((f) => f.host === host);
  const latest = data?.latest;
  const stats = data?.stats;

  return (
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 bg-ink/20 [animation:fade-in_150ms_ease-out]" onClick={onClose} aria-hidden="true" />
      <aside role="dialog" aria-modal="true" aria-labelledby="site-sheet-title"
        className="absolute inset-y-0 right-0 flex w-full max-w-[480px] flex-col border-l border-line bg-surface shadow-pop [animation:sheet-in_220ms_var(--ease-out-quint)]">
        <header className="flex items-start justify-between gap-4 border-b border-line px-6 py-5">
          <div className="min-w-0">
            <p className="text-[12px] text-ink-3">Site</p>
            <h2 id="site-sheet-title" className="mt-0.5 break-all text-[18px] font-semibold tracking-[-0.01em] text-ink">{host}</h2>
            {stats && <div className="mt-2"><StatusLabel status={siteStatus(stats)} /></div>}
          </div>
          <button ref={closeRef} type="button" onClick={onClose} aria-label="Close site details"
            className="grid size-8 shrink-0 place-items-center rounded-lg text-ink-3 transition-colors hover:bg-sunken hover:text-ink">
            <X className="size-4" strokeWidth={2} />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto px-6 py-5">
          {error && !data && <p className="text-[13px] text-crit">Couldn't load this site: {error.message}</p>}
          {!data && !error && (
            <div className="space-y-3"><Skeleton className="h-16" /><Skeleton className="h-40" /><Skeleton className="h-24" /></div>
          )}
          {data && latest && (
            <>
              <dl className="grid grid-cols-3 divide-x divide-line rounded-[10px] border border-line">
                {[
                  ["Connections", fmtInt(stats?.connections ?? data.history.length)],
                  ["Failed", fmtInt(stats?.failures ?? 0)],
                  ["Last seen", timeAgo(latest.ts)],
                ].map(([k, v]) => (
                  <div key={k} className="px-4 py-3">
                    <dt className="text-[12px] text-ink-3">{k}</dt>
                    <dd className="tnum mt-0.5 text-[16px] font-semibold text-ink">{v}</dd>
                  </div>
                ))}
              </dl>

              {siteFindings.length > 0 && (
                <section className="mt-6">
                  <h3 className="text-[13px] font-semibold text-ink">Findings</h3>
                  <ul className="mt-2 space-y-2">
                    {siteFindings.map((f) => (
                      <li key={f.id} className="rounded-[10px] border border-line p-3.5">
                        <div className="flex items-center gap-2"><SeverityBadge severity={f.severity} /><span className="text-[13px] font-medium text-ink">{f.title}</span></div>
                        <p className="mt-2 text-[13px] text-ink-2">{f.detail}</p>
                        <p className="mt-1.5 text-[13px] text-ink"><span className="font-medium">What to do: </span>{f.remediation}</p>
                      </li>
                    ))}
                  </ul>
                </section>
              )}

              <section className="mt-6">
                <h3 className="text-[13px] font-semibold text-ink">Latest connection</h3>
                <dl className="mt-2 divide-y divide-line text-[13px]">
                  {([
                    ["Key exchange", latest.group_name, true],
                    ["Cipher suite", latest.cipher_suite, true],
                    ["TLS version", latest.tls_version?.replace("TLS", "TLS "), false],
                    ["Certificate", latest.cert_subject, true],
                    ["Issuer", latest.cert_issuer, true],
                    ["Expires", latest.cert_not_valid_after && new Date(latest.cert_not_valid_after).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" }), false],
                    ["Signature", latest.cert_signature_algorithm, true],
                    ["Problem", latest.error, false],
                  ] as const).filter(([, v]) => v).map(([k, v, mono]) => (
                    <div key={k} className="grid grid-cols-[120px_1fr] gap-3 py-2.5">
                      <dt className="text-ink-3">{k}</dt>
                      <dd className={cx("break-words text-ink", mono && "font-mono text-[12.5px]")}>{v}</dd>
                    </div>
                  ))}
                  <div className="grid grid-cols-[120px_1fr] gap-3 py-2.5">
                    <dt className="text-ink-3">Chain</dt>
                    <dd><CertLabel ok={latest.outcome === "ok"} valid={latest.chain_valid} nameOk={latest.hostname_matches} /></dd>
                  </div>
                </dl>
              </section>

              <section className="mt-6">
                <h3 className="text-[13px] font-semibold text-ink">Recent connections</h3>
                <ol className="mt-2 divide-y divide-line rounded-[10px] border border-line">
                  {data.history.slice(0, 12).map((c) => (
                    <li key={c.id} className="flex items-center gap-3 px-3.5 py-2 text-[13px]">
                      <KindMark kind={connKind(c)} />
                      <span className="tnum w-[118px] shrink-0 text-ink-2">{fmtDateTime(c.ts)}</span>
                      <span className="truncate font-mono text-[12px] text-ink-2">{c.outcome === "ok" ? c.group_name : c.error}</span>
                    </li>
                  ))}
                </ol>
              </section>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
