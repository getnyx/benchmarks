"""Build the results index that the website reads.

``results/index.json`` lists every run with enough summary to draw the
leaderboard and history charts without downloading each bundle. A run is
listed only after its bundle validates.
"""

from __future__ import annotations

import json
from pathlib import Path

from .validate import validate_bundle


def summarize(run: dict) -> dict:
    return {
        "run_id": run["run_id"],
        "created_at": run["created_at"],
        "channel": run["channel"],
        "status": run["status"],
        "label": run.get("label"),
        "runner": run["environment"].get("runner"),
        "dataset": {k: run["dataset"][k] for k in ("id", "title", "first_party", "commit", "version", "case_count", "scoring_mode")}
        | {k: run["dataset"][k] for k in ("vulnerable", "safe") if k in run["dataset"]},
        "scanners": [
            {
                "id": s["id"],
                "name": s["name"],
                "version": s["version"],
                "commit": s.get("commit"),
                "status": s["status"],
                "metrics": s["metrics"]["overall"],
                **({"coverage": s["coverage"]} if s.get("coverage") else {}),
                "scan_seconds_median": s["timing"]["scan_seconds_median"],
                "peak_rss_bytes": s["memory"]["peak_rss_bytes"],
            }
            for s in run["scanners"]
        ],
        **({"excluded_scanners": run["excluded_scanners"]} if run.get("excluded_scanners") else {}),
    }


def build_index(root: Path) -> dict:
    runs = []
    for d in sorted((root / "runs").glob("*/")):
        rp, cp = d / "run.json", d / "cases.json"
        if not (rp.exists() and cp.exists()):
            continue
        run, cases = json.loads(rp.read_text()), json.loads(cp.read_text())
        if validate_bundle(run, cases):
            continue
        runs.append(summarize(run))
    runs.sort(key=lambda r: r["created_at"], reverse=True)
    return {"schema_version": "1", "runs": runs}
