#!/usr/bin/env python3
"""Validate downloaded bundles and move the valid ones into results/runs/.

    stage_bundles.py INCOMING_DIR RESULTS_RUNS_DIR

A bundle is accepted only if run.json and cases.json pass nyxbench's
validation, its run id is a safe directory name, it is under the size limit,
and it holds only the files a bundle may hold. Rejected bundles are listed and
skipped; partial runs (a scanner crashed or timed out) are accepted, because
failures are published, not hidden.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from nyxbench.validate import validate_bundle  # noqa: E402

MAX_BYTES = 64 * 1024 * 1024
SCANNER_ID = r"[a-z]+(?:-[a-z]+)*"
ALLOWED = re.compile(
    rf"^(run\.json|cases\.json|findings/{SCANNER_ID}\.json\.gz|"
    rf"raw/{SCANNER_ID}/[A-Za-z0-9_.-]+\.json\.gz|logs/{SCANNER_ID}/[A-Za-z0-9_.-]+\.txt)$"
)
RUN_ID = re.compile(r"^\d{8}-\d{6}-(stable|nightly)-[a-z0-9-]+-[0-9a-f]{8}$")


def report_bundles(present: bool) -> None:
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as fh:
            fh.write(f"has_bundles={'true' if present else 'false'}\n")


def main() -> int:
    incoming, dest = Path(sys.argv[1]), Path(sys.argv[2])
    try:
        run_dirs = sorted(p for p in incoming.iterdir() if p.is_dir())
    except FileNotFoundError:
        run_dirs = []
    if not run_dirs:
        print("no benchmark bundles to publish")
        report_bundles(False)
        return 0
    dest.mkdir(parents=True, exist_ok=True)
    rejected = 0
    for run_dir in run_dirs:
        why = None
        files = [f for f in run_dir.rglob("*") if f.is_file() or f.is_symlink()]
        if any(f.is_symlink() for f in files):
            why = "contains a symlink"
        elif not RUN_ID.match(run_dir.name):
            why = "bad run id"
        elif sum(f.stat().st_size for f in files) > MAX_BYTES:
            why = "too large"
        else:
            bad = [f for f in files if not ALLOWED.match(f.relative_to(run_dir).as_posix())]
            if bad:
                why = f"unexpected file {bad[0].relative_to(run_dir)}"
        if not why:
            try:
                run = json.loads((run_dir / "run.json").read_text())
                cases = json.loads((run_dir / "cases.json").read_text())
            except (OSError, ValueError) as exc:
                why = f"unreadable: {exc}"
            else:
                problems = validate_bundle(run, cases)
                if problems:
                    why = "; ".join(problems[:3])
                elif run["run_id"] != run_dir.name:
                    why = "run id does not match directory"
        if why:
            print(f"rejected {run_dir.name}: {why}")
            rejected += 1
            continue
        target = dest / run_dir.name
        if target.exists():
            print(f"already published {run_dir.name}")
            continue
        shutil.copytree(run_dir, target)
        print(f"accepted {run_dir.name}")
    report_bundles(rejected < len(run_dirs))
    return 1 if rejected else 0


if __name__ == "__main__":
    sys.exit(main())
