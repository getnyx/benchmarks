#!/usr/bin/env python3
"""Report a demo scan's outcome to the website backend.

1. PUT {DEMO_CALLBACK_URL}/internal/jobs/<job_id>/bundle with the scan's packed
   `nyx serve` state (bundle.tar.gz), if the scan succeeded.
2. POST {DEMO_CALLBACK_URL}/internal/jobs/<job_id>/complete with a JSON body
   holding the scan summary, or a failure.

Both are signed with HMAC-SHA256 over "<timestamp>.<body>" using
DEMO_CALLBACK_SECRET (headers X-Nyx-Timestamp, X-Nyx-Signature,
X-Nyx-Delivery). The backend rejects stale or unsigned requests, checks that
the job id and GitHub run id match a job it dispatched, and refuses to mark a
job done unless its bundle arrived first.

Usage: demo_callback.py --job-id UUID --status success|failure|cancelled|skipped \\
           [--summary summary.json --bundle bundle.tar.gz]
Environment: DEMO_CALLBACK_URL, DEMO_CALLBACK_SECRET, GITHUB_RUN_ID,
             GITHUB_RUN_ATTEMPT, GITHUB_REPOSITORY.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

JOB_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_BODY = 64 * 1024
MAX_BUNDLE = 50 * 1024 * 1024


def build_body(job_id: str, status: str, summary: dict | None, env=os.environ) -> bytes:
    if not JOB_ID_RE.match(job_id):
        raise ValueError("bad job id")
    if status not in ("success", "failure", "cancelled", "skipped"):
        raise ValueError("bad status")
    ok = status == "success" and summary is not None
    payload = {
        "kind": "demo.completed" if ok else "demo.failed",
        "job_id": job_id,
        "status": status if ok or status != "success" else "failure",
        "github": {
            "repository": env.get("GITHUB_REPOSITORY"),
            "run_id": int(env.get("GITHUB_RUN_ID", "0")),
            "run_attempt": int(env.get("GITHUB_RUN_ATTEMPT", "1")),
        },
        "summary": summary if ok else None,
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    if len(body) > MAX_BODY:
        raise ValueError("body too large")
    return body


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def send(url: str, method: str, body: bytes, content_type: str, secret: str) -> bool:
    """Send once, retrying network and server errors. The signature and delivery id stay the same across retries."""
    ts = str(int(time.time()))
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Content-Type": content_type,
        "X-Nyx-Timestamp": ts,
        "X-Nyx-Signature": sign(secret, ts, body),
        "X-Nyx-Delivery": str(uuid.uuid4()),
    })
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 - URL from environment variable
                print(method, resp.status, resp.read(200).decode(errors="replace"))
                return True
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                print(f"{method} rejected: {e.code} {e.read(300).decode(errors='replace')}", file=sys.stderr)
                return False
            time.sleep(5 * (attempt + 1))
        except OSError:
            time.sleep(5 * (attempt + 1))
    print(f"{method} failed after retries", file=sys.stderr)
    return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-id", required=True)
    ap.add_argument("--status", required=True)
    ap.add_argument("--summary")
    ap.add_argument("--bundle")
    a = ap.parse_args(argv)
    base = os.environ["DEMO_CALLBACK_URL"].rstrip("/")
    if not base.startswith("https://") and not base.startswith("http://localhost"):
        raise ValueError("callback url must be https")
    secret = os.environ["DEMO_CALLBACK_SECRET"]

    summary = None
    status = a.status
    if status == "success":
        if a.summary and Path(a.summary).is_file() and a.bundle and Path(a.bundle).is_file():
            bundle = Path(a.bundle).read_bytes()
            if len(bundle) > MAX_BUNDLE:
                print(f"bundle is {len(bundle)} bytes, over the {MAX_BUNDLE} limit", file=sys.stderr)
                status = "failure"
            elif send(f"{base}/internal/jobs/{a.job_id}/bundle", "PUT", bundle, "application/gzip", secret):
                summary = json.loads(Path(a.summary).read_text(encoding="utf-8"))
            else:
                status = "failure"
        else:
            status = "failure"
    body = build_body(a.job_id, status, summary)
    return 0 if send(f"{base}/internal/jobs/{a.job_id}/complete", "POST", body, "application/json", secret) else 1


if __name__ == "__main__":
    sys.exit(main())
