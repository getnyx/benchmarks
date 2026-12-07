"""Scan one repository with `nyx serve` and package the result for demo.getnyx.io.

The demo shows Nyx's own browser UI, not a copy of it. That UI reads scans from
the project database that `nyx serve` writes, so the scan has to go through the
server: start `nyx serve` on the checkout, start a deep scan through its API
(the same request the UI's "Start scan" button sends, with the deep engine
profile and dynamic verification off), wait for it, then pack Nyx's config and data directories into a bundle.

The demo container later unpacks the bundle and the same source tree at the same
absolute paths and runs `nyx serve` again, so the UI opens on this scan.

Usage (Actions, or locally to make a bundle for development):

  python3 -I scripts/demo_serve_scan.py --checkout-name owner/repo   # prints the directory name

  python3 -I scripts/demo_serve_scan.py --nyx ./nyx --root /tmp/nyxdemo \\
      --source /tmp/nyxdemo/src/juice-shop --bundle out/bundle.tar.gz --summary out/summary.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path


class ScanError(RuntimeError):
    pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port: int, method: str, path: str, body: dict | None = None, csrf: str | None = None, timeout: float = 30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if data is not None:
        req.add_header("content-type", "application/json")
    if csrf:
        req.add_header("x-nyx-csrf", csrf)
    with urllib.request.urlopen(req, timeout=timeout) as res:  # noqa: S310 - loopback only
        text = res.read().decode()
    return json.loads(text) if text.strip() else None


def state_env(root: Path) -> dict[str, str]:
    """Pin every directory Nyx resolves through XDG, so the container finds the same files."""
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "LANG", "LC_ALL", "TZ"}}
    for name, sub in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"), ("XDG_CACHE_HOME", "cache"), ("HOME", "home")):
        (root / sub).mkdir(parents=True, exist_ok=True)
        env[name] = str(root / sub)
    return env


def wait_healthy(port: int, proc: subprocess.Popen, deadline: float) -> None:
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ScanError(f"nyx serve exited with code {proc.returncode}")
        try:
            if (call(port, "GET", "/api/health", timeout=2) or {}).get("status") == "ok":
                return
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(0.25)
    raise ScanError("nyx serve did not become healthy")


def run_scan(nyx: Path, root: Path, source: Path, timeout_s: float) -> dict:
    port = free_port()
    log = open(root / "serve.log", "w")  # noqa: SIM115 - closed below
    proc = subprocess.Popen(
        [str(nyx), "serve", str(source), "--port", str(port), "--no-browser"],
        env=state_env(root), stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    try:
        deadline = time.monotonic() + timeout_s
        wait_healthy(port, proc, min(deadline, time.monotonic() + 60))
        csrf = call(port, "GET", "/api/session")["csrf_token"]
        started = call(port, "POST", "/api/scans", {"verify": False, "engine_profile": "deep"}, csrf=csrf)
        job_id = (started or {}).get("job_id")
        if not job_id:
            raise ScanError(f"unexpected response to POST /api/scans: {started!r}")
        while True:
            if time.monotonic() > deadline:
                raise ScanError(f"scan did not finish within {int(timeout_s)} seconds")
            if proc.poll() is not None:
                raise ScanError(f"nyx serve exited with code {proc.returncode} during the scan")
            scan = call(port, "GET", f"/api/scans/{job_id}")
            if scan and scan.get("status") not in {"queued", "running", "pending"}:
                break
            time.sleep(1)
        if scan.get("status") != "completed":
            raise ScanError(f"scan ended with status {scan.get('status')}: {scan.get('error')}")
        summary = call(port, "GET", "/api/findings/summary") or {}
        health = call(port, "GET", "/api/health") or {}
        return {"scan": scan, "summary": summary, "nyx_version": health.get("version")}
    finally:
        # SIGTERM lets the server close its database cleanly before we pack it.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=20)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            os.killpg(proc.pid, signal.SIGKILL)
        log.close()


def pack(root: Path, bundle: Path) -> None:
    """Config and data only. The source tree is fetched again by commit, so the bundle stays small."""
    bundle.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle, "w:gz") as tar:
        for sub in ("config", "data"):
            tar.add(root / sub, arcname=sub)


def summarize(result: dict) -> dict:
    scan, summary = result["scan"], result["summary"]
    by_sev = summary.get("by_severity") or {}
    return {
        "schema_version": "2",
        "nyx_version": result.get("nyx_version") or scan.get("engine_version"),
        "scan_id": scan["id"],
        "started_at": scan.get("started_at"),
        "finished_at": scan.get("finished_at"),
        "duration_s": round(float(scan.get("duration_secs") or 0), 3),
        "files_scanned": int(scan.get("files_scanned") or 0),
        "languages": list(scan.get("languages") or []),
        "findings": {
            "total": int(summary.get("total") or scan.get("finding_count") or 0),
            "high": int(by_sev.get("HIGH", 0)),
            "medium": int(by_sev.get("MEDIUM", 0)),
            "low": int(by_sev.get("LOW", 0)),
        },
    }


REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


def checkout_name(repository: str) -> str:
    """Directory the checkout lives in; Nyx names the project after it. Must match
    checkoutName() in getnyx/website packages/schemas/src/demo.ts."""
    if not REPO_RE.match(repository):
        raise ValueError("not a GitHub repository name")
    name = re.sub(r"[^A-Za-z0-9._-]", "-", repository.split("/", 1)[1]).lstrip(".")
    return name or "repo"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "--checkout-name":
        print(checkout_name(argv[1]))
        return 0
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--nyx", required=True, type=Path)
    p.add_argument("--root", required=True, type=Path, help="state root; the container uses the same path")
    p.add_argument("--source", required=True, type=Path, help="checkout to scan, normally ROOT/src/NAME")
    p.add_argument("--bundle", required=True, type=Path)
    p.add_argument("--summary", required=True, type=Path)
    p.add_argument("--timeout", type=float, default=900)
    a = p.parse_args(argv)
    root, source = a.root.resolve(), a.source.resolve()
    if not source.is_dir():
        print(f"no source tree at {source}", file=sys.stderr)
        return 2
    try:
        result = run_scan(a.nyx.resolve(), root, source, a.timeout)
    except ScanError as exc:
        print(f"scan failed: {exc}", file=sys.stderr)
        log = root / "serve.log"
        if log.exists():
            print(log.read_text()[-4000:], file=sys.stderr)
        return 1
    pack(root, a.bundle)
    doc = summarize(result)
    a.summary.parent.mkdir(parents=True, exist_ok=True)
    a.summary.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"scan {doc['scan_id']}: {doc['findings']['total']} findings in {doc['files_scanned']} files, {doc['duration_s']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
