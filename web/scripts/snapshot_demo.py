"""Snapshot the synthetic demo API into web/src/demo/snapshot.json.

Used by the static demo build (`npm run build:demo`, deployed to Vercel),
which has no backend. Run from the repo root:

    python web/scripts/snapshot_demo.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

import dashboard  # noqa: E402
import demo  # noqa: E402
import events  # noqa: E402

OUT = ROOT / "web" / "src" / "demo" / "snapshot.json"


def main() -> None:
    app = dashboard.create_app(store=demo.build_demo_store(), demo=True)
    with TestClient(app) as client:
        def get(url: str):
            res = client.get(url)
            res.raise_for_status()
            return res.json()

        # the union of each filter's newest MAX_LIMIT rows, so every filter
        # view (and each site's history) can be answered client-side exactly
        conns: dict[int, dict] = {}
        for q in ("", "&classification=hybrid-pqc&outcome=ok",
                  "&classification=classical&outcome=ok", "&outcome=failed"):
            for row in get(f"/api/connections?limit={events.MAX_LIMIT}{q}"):
                conns[row["id"]] = row

        hosts = get("/api/hosts")
        snapshot = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "health": get("/healthz"),
            "summary": get("/api/summary"),
            "trend": get(f"/api/trend?days={events.MAX_TREND_DAYS}"),
            "findings": get("/api/findings"),
            "hosts": hosts,
            "connections": sorted(conns.values(), key=lambda c: (c["ts"], c["id"]), reverse=True),
        }
    OUT.write_text(json.dumps(snapshot, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} kB, {len(conns)} connections)")


if __name__ == "__main__":
    main()
