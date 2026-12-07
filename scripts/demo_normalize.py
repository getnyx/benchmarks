#!/usr/bin/env python3
"""Turn raw Nyx JSON from a demo scan into the demo result document.

The website reads only this document, never raw scanner output. It:
  * rewrites absolute paths to repository-relative POSIX paths,
  * keeps the fields the demo shows (severity, rule, location, flow),
  * attaches a short code excerpt around each flow step, read from the
    checkout that was scanned,
  * caps the number of findings and records that it did,
  * refuses anything that is not well-formed Nyx output.

Usage:
  demo_normalize.py --raw nyx.json --root CHECKOUT --target ID \
      --allowlist demo/allowlist.json --out result.json \
      [--sarif nyx.sarif] [--job-id UUID] [--nyx-version V] \
      [--started ISO] [--finished ISO] [--run-url URL] [--preset P]

Standard library only; run with python3 -I.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path, PurePosixPath

SCHEMA_VERSION = "1"
EXCERPT_RADIUS = 3
MAX_SNIPPET = 400
MAX_MESSAGE = 600
SEVERITIES = ("High", "Medium", "Low", "Info")
JOB_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
RUN_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/\d+(/attempts/\d+)?$")


REPAIRED: list[str] = []


class Invalid(Exception):
    pass


def rel(path: str, root: Path) -> str | None:
    """Repository-relative POSIX path, or None if it escapes the root."""
    if not isinstance(path, str) or not path:
        return None
    p = Path(path)
    if not p.is_absolute():
        p = root / p
    try:
        r = p.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return None
    out = PurePosixPath(*r.parts).as_posix()
    if out.startswith("..") or "\x00" in out:
        return None
    # Nyx 0.9.0 sometimes reports a cross-file callee as "<package>::<path>"
    # joined onto the scan root (for example "juice-shop::lib/accuracy.ts").
    # Use the real file when it exists, and count the repair.
    first = out.split("/", 1)[0]
    if "::" in first:
        candidate = out.split("::", 1)[1]
        if (root / candidate).is_file():
            REPAIRED.append(out)
            return candidate
    return out


def clip(s, n):
    if not isinstance(s, str):
        return None
    s = s.replace("\r", "")
    return s if len(s) <= n else s[: n - 1] + "…"


class Excerpts:
    """Reads source lines once per file; never follows paths outside root."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.cache: dict[str, list[str] | None] = {}

    def lines(self, relpath: str):
        if relpath not in self.cache:
            p = (self.root / relpath).resolve()
            try:
                p.relative_to(self.root)
                if not p.is_file() or p.stat().st_size > 2_000_000:
                    raise OSError
                self.cache[relpath] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except (OSError, ValueError):
                self.cache[relpath] = None
        return self.cache[relpath]

    def around(self, relpath: str, line: int):
        src = self.lines(relpath)
        if not src or not isinstance(line, int) or line < 1 or line > len(src):
            return None
        start = max(1, line - EXCERPT_RADIUS)
        end = min(len(src), line + EXCERPT_RADIUS)
        return {"start_line": start, "lines": [clip(l, MAX_SNIPPET) for l in src[start - 1 : end]]}


def norm_severity(s):
    if isinstance(s, str):
        for k in SEVERITIES:
            if s.lower() == k.lower():
                return k
    return "Info"


def normalize(raw: dict, root: Path, max_findings: int):
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
        raise Invalid("not Nyx JSON output: missing findings array")
    REPAIRED.clear()
    ex = Excerpts(root)
    out = []
    dropped_outside = 0
    for f in raw["findings"]:
        if not isinstance(f, dict):
            raise Invalid("finding is not an object")
        path = rel(f.get("path"), root)
        if path is None:
            dropped_outside += 1
            continue
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        flow = []
        for st in ev.get("flow_steps") or []:
            if not isinstance(st, dict):
                continue
            sp = rel(st.get("file"), root)
            if sp is None:
                continue
            flow.append({
                "kind": st.get("kind") if st.get("kind") in ("source", "assignment", "call", "phi", "sink") else "call",
                "path": sp,
                "line": st.get("line") if isinstance(st.get("line"), int) else None,
                "col": st.get("col") if isinstance(st.get("col"), int) else None,
                "snippet": clip(st.get("snippet"), MAX_SNIPPET),
                "symbol": clip(st.get("callee") or st.get("variable"), 120),
            })
        line = f.get("line") if isinstance(f.get("line"), int) else None
        sym = ev.get("symbolic") if isinstance(ev.get("symbolic"), dict) else {}
        out.append({
            "id": clip(str(f.get("finding_id") or f.get("stable_hash") or ""), 120),
            "rule": clip(str(f.get("id") or "").split(" (")[0], 120),
            "title": clip(f.get("message"), MAX_MESSAGE),
            "explanation": clip(ev.get("explanation"), MAX_MESSAGE),
            "severity": norm_severity(f.get("severity")),
            "confidence": f.get("confidence") if f.get("confidence") in ("High", "Medium", "Low") else None,
            "category": clip(f.get("category"), 40),
            "path": path,
            "line": line,
            "col": f.get("col") if isinstance(f.get("col"), int) else None,
            "rank_score": f.get("rank_score") if isinstance(f.get("rank_score"), (int, float)) else None,
            "source_kind": clip(ev.get("source_kind"), 40),
            "symbolic_verdict": clip(sym.get("verdict"), 40),
            "flow": flow,
            "excerpt": ex.around(path, line) if line else None,
        })
    order = {s: i for i, s in enumerate(SEVERITIES)}
    out.sort(key=lambda x: (order[x["severity"]], -(x["rank_score"] or 0), x["path"], x["line"] or 0))
    total = len(out)
    shown = out[:max_findings]
    summary = {
        "total": total,
        "shown": len(shown),
        "truncated": total > len(shown),
        "dropped_outside_root": dropped_outside,
        "by_severity": {s: c for s, c in Counter(x["severity"] for x in out).items()},
        "by_rule": dict(Counter(x["rule"] for x in out).most_common(25)),
        "files_with_findings": len({x["path"] for x in out}),
        "chains": len(raw.get("chains") or []) if isinstance(raw.get("chains"), list) else 0,
        "paths_repaired": len(REPAIRED),
    }
    return shown, summary


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--allowlist", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sarif")
    ap.add_argument("--job-id")
    ap.add_argument("--nyx-version")
    ap.add_argument("--action-ref")
    ap.add_argument("--preset", default="default")
    ap.add_argument("--started")
    ap.add_argument("--finished")
    ap.add_argument("--duration-s", type=float)
    ap.add_argument("--run-url")
    ap.add_argument("--origin", default="github-actions", choices=["github-actions", "preloaded"])
    a = ap.parse_args(argv)

    allow = json.loads(Path(a.allowlist).read_text())
    targets = {t["id"]: t for t in allow["targets"]}
    if a.target not in targets:
        raise Invalid(f"target {a.target!r} is not on the allowlist")
    t = targets[a.target]
    limits = allow["limits"]
    if a.job_id and not JOB_ID_RE.match(a.job_id):
        raise Invalid("job id is not a lowercase UUID")
    if a.run_url and not RUN_URL_RE.match(a.run_url):
        raise Invalid("run url is not a GitHub Actions run url")

    raw_path = Path(a.raw)
    if raw_path.stat().st_size > limits["max_result_mb"] * 4 * 1024 * 1024:
        raise Invalid("raw output is larger than the limit allows")
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    findings, summary = normalize(raw, Path(a.root), int(limits["max_findings"]))

    sarif_info = None
    if a.sarif and Path(a.sarif).is_file():
        s = json.loads(Path(a.sarif).read_text(encoding="utf-8"))
        runs = s.get("runs") if isinstance(s, dict) else None
        if not isinstance(runs, list) or not runs:
            raise Invalid("SARIF has no runs")
        sarif_info = {"version": s.get("version"), "results": sum(len(r.get("results") or []) for r in runs)}

    doc = {
        "schema_version": SCHEMA_VERSION,
        "origin": a.origin,
        "job_id": a.job_id,
        "target": {k: t[k] for k in ("id", "title", "repository", "commit", "license", "languages")},
        "scanner": {"name": "nyx", "version": a.nyx_version, "action_ref": a.action_ref,
                    "preset": a.preset},
        "run": {"url": a.run_url, "started_at": a.started, "finished_at": a.finished,
                "duration_s": a.duration_s},
        "summary": summary,
        "sarif": sarif_info,
        "dynamic_verification": "disabled (--no-verify)",
        "findings": findings,
    }
    body = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    if len(body.encode()) > limits["max_result_mb"] * 1024 * 1024:
        raise Invalid("normalized result is larger than the limit allows")
    Path(a.out).write_text(body, encoding="utf-8")
    print(f"{a.target}: {summary['total']} findings, {summary['shown']} kept, {len(body)//1024} KiB")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Invalid, json.JSONDecodeError, KeyError) as e:
        print(f"demo_normalize: {e}", file=sys.stderr)
        sys.exit(2)
