#!/usr/bin/env python3
"""Tell the website backend that new results are published.

Sends POST {INGEST_URL} with the index digest and the newest run ids, signed
with HMAC-SHA256 over "<timestamp>.<body>" using INGEST_SECRET. The website
rejects unsigned, stale (over 5 minutes) or replayed requests, then fetches
the bundles from R2 itself; nothing in this request is trusted as data.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request
from pathlib import Path


def main() -> None:
    index_path = Path(sys.argv[1])
    raw = index_path.read_bytes()
    index = json.loads(raw)
    body = json.dumps(
        {"kind": "benchmarks.published", "index_sha256": hashlib.sha256(raw).hexdigest(), "run_ids": [r["run_id"] for r in index["runs"][:20]]},
        separators=(",", ":"),
    ).encode()
    ts = str(int(time.time()))
    sig = hmac.new(os.environ["INGEST_SECRET"].encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        os.environ["INGEST_URL"],
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-Nyx-Timestamp": ts, "X-Nyx-Signature": f"sha256={sig}"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - URL from repository variable
        print(resp.status, resp.read(200).decode(errors="replace"))


if __name__ == "__main__":
    main()
