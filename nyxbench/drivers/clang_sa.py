"""Run the Clang Static Analyzer over every C and C++ file under a directory.

Clang analyses one translation unit at a time, so this driver runs
``clang --analyze`` on each source file in parallel and merges the per-file
SARIF into one JSON document::

    {"results": [{"file", "line", "rule", "message"}], "failed": [files]}

A file that does not compile (a missing system header, Windows-only code) is
listed under ``failed`` and contributes no findings. The driver uses only the
standard library and is run with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SOURCES = {".c": "c", ".cc": "c++", ".cpp": "c++", ".cxx": "c++", ".c++": "c++"}


def analyze(clang: str, idx: int, path: Path, checkers: str, includes: list[str], tmp: Path) -> tuple[list[dict], bool]:
    out = tmp / f"{idx}.sarif"
    argv = [clang, "--analyze", "-x", SOURCES[path.suffix.lower()], "-w", "-ferror-limit=0"]
    for inc in includes:
        argv += ["-I", inc]
    argv += ["-I", str(path.parent), "-Xanalyzer", f"-analyzer-checker={checkers}", "--analyzer-output", "sarif", "-o", str(out), str(path)]
    proc = subprocess.run(argv, capture_output=True, text=True)
    results = []
    if out.exists():
        try:
            doc = json.loads(out.read_text())
        except ValueError:
            doc = {}
        out.unlink()
        for run in doc.get("runs", []):
            for r in run.get("results", []):
                locs = r.get("locations") or []
                if not locs:
                    continue
                pl = locs[0].get("physicalLocation", {})
                uri = pl.get("artifactLocation", {}).get("uri", "")
                if uri.startswith("file://"):
                    uri = uri[len("file://"):]
                results.append(
                    {
                        "file": uri,
                        "line": int(pl.get("region", {}).get("startLine") or 0),
                        "rule": r.get("ruleId", ""),
                        "message": (r.get("message") or {}).get("text", "")[:500],
                    }
                )
    # Clang still writes a report when the TU has errors it recovered from;
    # a non-zero exit is recorded as a failed file either way.
    return results, proc.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clang", required=True)
    ap.add_argument("--checkers", required=True)
    ap.add_argument("--include", action="append", default=[])
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--out", required=True)
    ap.add_argument("root")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SOURCES)
    results: list[dict] = []
    failed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="clang-sa-") as td, ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        futs = {pool.submit(analyze, a.clang, i, f, a.checkers, a.include, Path(td)): f for i, f in enumerate(files)}
        for fut, f in futs.items():
            res, ok = fut.result()
            results += res
            if not ok:
                failed.append(f.relative_to(root).as_posix())
    results.sort(key=lambda r: (r["file"], r["line"], r["rule"]))
    Path(a.out).write_text(json.dumps({"files": len(files), "results": results, "failed": sorted(failed)}))
    print(f"clang-sa: {len(files)} files, {len(results)} findings, {len(failed)} did not compile", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
