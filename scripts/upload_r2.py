#!/usr/bin/env python3
"""Upload results/ to an R2 bucket with Wrangler.

    upload_r2.py RESULTS_DIR BUCKET

Run bundles are immutable, so a key that already exists is skipped. The index
is uploaded last, so readers never see an index entry before its bundle.
Requires CLOUDFLARE_API_TOKEN (R2 write on this bucket only) and
CLOUDFLARE_ACCOUNT_ID in the environment.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

WRANGLER = ["npx", "--yes", "wrangler@4.171.1"]
TYPES = {".json": "application/json", ".gz": "application/gzip", ".txt": "text/plain; charset=utf-8"}


def put(bucket: str, key: str, path: Path) -> None:
    ctype = TYPES.get(path.suffix, "application/octet-stream")
    subprocess.run([*WRANGLER, "r2", "object", "put", f"{bucket}/{key}", "--file", str(path), "--content-type", ctype, "--remote"], check=True)


def main() -> None:
    root, bucket = Path(sys.argv[1]), sys.argv[2]
    published = root / ".r2-published"
    done = set(published.read_text().split()) if published.exists() else set()
    for run in sorted((root / "runs").iterdir()):
        if run.name in done or not run.is_dir():
            continue
        for f in sorted(run.rglob("*")):
            if f.is_file():
                put(bucket, f"benchmarks/runs/{run.name}/{f.relative_to(run).as_posix()}", f)
        done.add(run.name)
    put(bucket, "benchmarks/index.json", root / "index.json")
    published.write_text("\n".join(sorted(done)) + "\n")


if __name__ == "__main__":
    main()
