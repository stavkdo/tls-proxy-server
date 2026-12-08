import type { ReactNode } from "react";
import type { Severity } from "../api";
import { KIND_LABEL, SEVERITY_LABEL, STATUS_LABEL, type ConnKind, type SiteStatus } from "../format";

export function cx(...parts: (string | false | null | undefined)[]) {
  return parts.filter(Boolean).join(" ");
}

/* ---------- containers ---------- */

export function Panel({ title, description, actions, children, className, bodyClassName }: {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cx("rounded-[10px] border border-line bg-surface shadow-panel", className)}>
      {(title || actions) && (
        <header className="flex min-h-14 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-5 py-3">
          <div className="min-w-[12rem] flex-1 basis-0">
            {title && <h2 className="text-[14px] font-semibold tracking-[-0.005em] text-ink">{title}</h2>}
            {description && <p className="mt-0.5 text-[12.5px] text-ink-3">{description}</p>}
          </div>
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

/* ---------- badges ---------- */

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-crit-bg text-crit border-crit-line",
  high: "bg-high-bg text-high border-high-line",
  medium: "bg-med-bg text-med border-med-line",
  low: "bg-low-bg text-low border-low-line",
};
const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-crit-dot",
  high: "bg-high-dot",
  medium: "bg-med-dot",
  low: "bg-low-dot",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={cx("inline-flex h-[22px] items-center gap-1.5 rounded-md border px-2 text-[12px] font-medium", SEVERITY_STYLE[severity])}>
      <SeverityGlyph severity={severity} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

/** Severity is encoded by bar count as well as colour (1-4 bars), never colour alone. */
export function SeverityGlyph({ severity }: { severity: Severity }) {
  const level = { low: 1, medium: 2, high: 3, critical: 4 }[severity];
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" className="shrink-0">
      {[0, 1, 2, 3].map((i) => (
        <rect key={i} x={i * 2.6} y={7 - i * 2} width="1.8" height={3 + i * 2} rx="0.6"
          className={i < level ? "fill-current" : "fill-current opacity-20"} />
      ))}
    </svg>
  );
}

export function SeverityDot({ severity }: { severity: Severity }) {
  return <span className={cx("inline-block size-2 shrink-0 rounded-full", SEVERITY_DOT[severity])} aria-hidden="true" />;
}

const KIND_SWATCH: Record<ConnKind, string> = {
  pqc: "bg-pqc",
  classical: "bg-classical",
  unknown: "bg-unknown",
  failed: "bg-failed",
};

/** Key-exchange marker. Shape differs per kind (filled, ring, dashed, cross) so it never relies on colour. */
export function KindMark({ kind, className }: { kind: ConnKind; className?: string }) {
  if (kind === "failed") {
    return (
      <svg viewBox="0 0 10 10" className={cx("size-2.5 shrink-0 text-failed", className)} aria-hidden="true">
        <path d="M2 2l6 6M8 2l-6 6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      </svg>
    );
  }
  if (kind === "pqc") return <span className={cx("inline-block size-2.5 shrink-0 rounded-full", KIND_SWATCH.pqc, className)} aria-hidden="true" />;
  return (
    <span aria-hidden="true" className={cx("inline-block size-2.5 shrink-0 rounded-full border-2",
      kind === "classical" ? "border-classical" : "border-dashed border-unknown", className)} />
  );
}

export function KindLabel({ kind, label }: { kind: ConnKind; label?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-2 whitespace-nowrap text-[13px]", kind === "failed" ? "text-failed" : "text-ink")}>
      <KindMark kind={kind} />
      {label ?? KIND_LABEL[kind]}
    </span>
  );
}

const STATUS_KIND: Record<SiteStatus, ConnKind> = {
  protected: "pqc",
  classical: "classical",
  untrusted: "classical",
  failing: "failed",
  unknown: "unknown",
};

export function StatusLabel({ status }: { status: SiteStatus }) {
  if (status === "untrusted") {
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-[13px] text-untrusted">
        <svg viewBox="0 0 12 12" className="size-3 shrink-0" aria-hidden="true">
          <path d="M6 1.2l4.2 1.6v3.1c0 2.4-1.8 4.3-4.2 4.9C3.6 10.2 1.8 8.3 1.8 5.9V2.8z" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
          <path d="M6 4v2.4M6 8.1v.2" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
        </svg>
        {STATUS_LABEL[status]}
      </span>
    );
  }
  return <KindLabel kind={STATUS_KIND[status]} label={STATUS_LABEL[status]} />;
}

export function CertLabel({ ok, valid, nameOk }: { ok: boolean; valid: boolean; nameOk: boolean | null }) {
  if (!ok) return <span className="text-[13px] text-ink-3">Not checked</span>;
  if (!valid) return <span className="text-[13px] font-medium text-crit">Untrusted</span>;
  if (nameOk === false) return <span className="text-[13px] font-medium text-high">Name mismatch</span>;
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px] text-ok">
      <svg viewBox="0 0 12 12" className="size-3" aria-hidden="true"><path d="M2.5 6.3l2.3 2.2 4.7-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
      Trusted
    </span>
  );
}

/* ---------- controls ---------- */

export function Segmented<T extends string>({ value, onChange, options, label }: {
  value: T;
  onChange: (v: T) => void;
  options: { value: T; label: ReactNode; count?: number }[];
  label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex h-8 items-center rounded-lg border border-line bg-sunken p-0.5">
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button key={o.value} type="button" role="radio" aria-checked={active} onClick={() => onChange(o.value)}
            className={cx(
              "inline-flex h-full items-center gap-1.5 rounded-md px-2.5 text-[12.5px] font-medium transition-colors duration-150",
              active ? "bg-surface text-ink shadow-[0_1px_2px_rgb(14_23_38/0.08)] ring-1 ring-line" : "text-ink-2 hover:text-ink",
            )}>
            {o.label}
            {o.count !== undefined && <span className={cx("tnum text-[11.5px]", active ? "text-ink-2" : "text-ink-3")}>{o.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function SearchInput({ value, onChange, placeholder, label }: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  label: string;
}) {
  return (
    <label className="relative inline-flex h-8 w-60 items-center">
      <span className="sr-only">{label}</span>
      <svg viewBox="0 0 16 16" className="pointer-events-none absolute left-2.5 size-3.5 text-ink-3" aria-hidden="true">
        <circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path d="M10.5 10.5L14 14" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      </svg>
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder}
        className="h-full w-full rounded-lg border border-line bg-surface pl-8 pr-2.5 text-[13px] text-ink outline-none transition-colors duration-150 hover:border-line-strong focus:border-m3 focus:ring-3 focus:ring-m4/25" />
    </label>
  );
}

/* ---------- states ---------- */

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("skeleton", className)} aria-hidden="true" />;
}

export function EmptyState({ icon, title, children, action }: {
  icon?: ReactNode;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      {icon && <div className="mb-3 grid size-10 place-items-center rounded-full bg-sunken text-ink-3">{icon}</div>}
      <p className="text-[14px] font-medium text-ink">{title}</p>
      {children && <div className="mt-1 max-w-[46ch] text-[13px] text-ink-2">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorNote({ error, onRetry }: { error: Error; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-start justify-between gap-4 rounded-[10px] border border-crit-line bg-crit-bg px-4 py-3 text-[13px] text-crit">
      <div>
        <p className="font-medium">Can't reach the dashboard API</p>
        <p className="mt-0.5 text-crit/80">{error.message}. Check that the dashboard server is running and, for live data, that PostgreSQL is up.</p>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="shrink-0 rounded-md border border-crit-line bg-surface px-2.5 py-1 font-medium hover:bg-crit-bg">
          Retry
        </button>
      )}
    </div>
  );
}

/* ---------- table ---------- */

export const th = "sticky top-0 z-[1] h-9 border-b border-line bg-[#f7f8f9] px-4 text-left text-[12px] font-medium text-ink-3 whitespace-nowrap first:pl-5 last:pr-5";
export const td = "h-11 border-b border-line px-4 text-[13px] first:pl-5 last:pr-5";
