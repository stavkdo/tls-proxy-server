import { useCallback, useEffect, useState } from "react";
import { usePoll, type Finding, type Health, type Host } from "./api";
import { DemoBanner, Shell, type Route } from "./components/Shell";
import { SiteSheet } from "./components/SiteSheet";
import { ErrorNote } from "./components/ui";
import { Connections } from "./pages/Connections";
import { Findings } from "./pages/Findings";
import { Overview } from "./pages/Overview";
import { Sites } from "./pages/Sites";

const ROUTES: Route[] = ["overview", "findings", "sites", "connections"];
const TITLES: Record<Route, string> = { overview: "Overview", findings: "Findings", sites: "Sites", connections: "Connections" };

/** `#/findings?kind=quantum-vulnerable` -> route "findings", kind "quantum-vulnerable" */
function parseHash(): { route: Route; kind: string | null } {
  const [path, query = ""] = window.location.hash.replace(/^#\/?/, "").split("?");
  const route = ROUTES.includes(path as Route) ? (path as Route) : "overview";
  return { route, kind: route === "findings" ? new URLSearchParams(query).get("kind") : null };
}

export default function App() {
  const [{ route, kind }, setLocation] = useState(parseHash);
  const [site, setSite] = useState<string | null>(null);

  useEffect(() => {
    const onHash = () => setLocation(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  useEffect(() => { document.title = `${TITLES[route]} · Eru`; }, [route]);

  const navigate = useCallback((r: Route, findingKind?: string) => {
    window.location.hash = findingKind ? `/${r}?kind=${encodeURIComponent(findingKind)}` : `/${r}`;
    setLocation({ route: r, kind: findingKind ?? null });
    window.scrollTo({ top: 0 });
  }, []);
  const openFindings = useCallback((k?: string) => navigate("findings", k), [navigate]);
  const closeSite = useCallback(() => setSite(null), []);

  // shared data: several pages and the sidebar badge use these
  const health = usePoll<Health>("/healthz", 30_000);
  const hosts = usePoll<Host[]>("/api/hosts");
  const findings = usePoll<Finding[]>("/api/findings");
  const offline = !!(hosts.error || findings.error);

  return (
    <Shell route={route} onNavigate={navigate} findingsCount={findings.data?.length} demo={health.data?.demo}
      updatedAt={hosts.updatedAt} offline={offline}>
      {health.data?.demo && <DemoBanner />}
      {offline && !hosts.data && <div className="mb-6"><ErrorNote error={(hosts.error ?? findings.error)!} onRetry={() => { hosts.reload(); findings.reload(); }} /></div>}
      {route === "overview" && <Overview hosts={hosts.data} findings={findings.data} onOpenFindings={openFindings} onOpenSite={setSite} onOpenSites={() => navigate("sites")} />}
      {route === "findings" && <Findings key={kind ?? "all"} findings={findings.data} onOpenSite={setSite} kind={kind} onClearKind={() => navigate("findings")} />}
      {route === "sites" && <Sites hosts={hosts.data} findings={findings.data} onOpenSite={setSite} />}
      {route === "connections" && <Connections onOpenSite={setSite} />}
      <SiteSheet host={site} findings={findings.data ?? []} onClose={closeSite} />
    </Shell>
  );
}
