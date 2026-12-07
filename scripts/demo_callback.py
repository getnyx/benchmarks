#!/usr/bin/env python3
"""Report a demo scan's outcome to the website backend.

POST {DEMO_CALLBACK_URL}/internal/jobs/<job_id>/complete with a JSON body, signed with HMAC-SHA256 over
"<timestamp>.<body>" using DEMO_CALLBACK_SECRET (headers X-Nyx-Timestamp,
X-Nyx-Signature, X-Nyx-Delivery). The backend rejects stale, unsigned or
replayed deliveries, checks that the job id and GitHub run id match a job it
dispatched, and validates the result against its own schema before storing it.

Usage: demo_callback.py --job-id UUID --status success|failure|cancelled \
           [--result result.json]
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
MAX_BODY = 8 * 1024 * 1024 + 4096


def build_body(job_id: str, status: str, result: dict | None, env=os.environ) -> bytes:
    if not JOB_ID_RE.match(job_id):
        raise ValueError("bad job id")
    if status not in ("success", "failure", "cancelled", "skipped"):
        raise ValueError("bad status")
    if result is not None and result.get("job_id") != job_id:
        raise ValueError("result belongs to another job")
    payload = {
        "kind": "demo.completed" if status == "success" and result is not None else "demo.failed",
        "job_id": job_id,
        "status": status if result is not None or status != "success" else "failure",
        "github": {
            "repository": env.get("GITHUB_REPOSITORY"),
            "run_id": int(env.get("GITHUB_RUN_ID", "0")),
            "run_attempt": int(env.get("GITHUB_RUN_ATTEMPT", "1")),
        },
        "result": result,
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    if len(body) > MAX_BODY:
        raise ValueError("body too large")
    return body


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-id", required=True)
    ap.add_argument("--status", required=True)
    ap.add_argument("--result")
    a = ap.parse_args(argv)
    result = None
    if a.result and Path(a.result).is_file():
        result = json.loads(Path(a.result).read_text(encoding="utf-8"))
    body = build_body(a.job_id, a.status, result)
    ts = str(int(time.time()))
    base = os.environ["DEMO_CALLBACK_URL"].rstrip("/")
    if not base.startswith("https://") and not base.startswith("http://localhost"):
        raise ValueError("callback url must be https")
    req = urllib.request.Request(
        f"{base}/internal/jobs/{a.job_id}/complete",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Nyx-Timestamp": ts,
            "X-Nyx-Signature": sign(os.environ["DEMO_CALLBACK_SECRET"], ts, body),
            "X-Nyx-Delivery": str(uuid.uuid4()),
        },
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - URL from environment variable
                print(resp.status, resp.read(200).decode(errors="replace"))
                return 0
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                print(f"callback rejected: {e.code}", file=sys.stderr)
                return 1
            time.sleep(5 * (attempt + 1))
        except OSError:
            time.sleep(5 * (attempt + 1))
    print("callback failed after retries", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
