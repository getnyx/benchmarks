"""Scan one repository with `nyx serve` and snapshot what Nyx's UI shows, for demo.getnyx.io.

The demo shows Nyx's own browser UI, not a copy of it, but runs no Nyx: the
site is plain Cloudflare Workers on the free plan. So the scan happens here, in
GitHub Actions: start `nyx serve` on the checkout, start a deep scan through
its API (the same request the UI's "Start scan" button sends, with dynamic
verification off), wait for it, then save Nyx's own answers to the requests its
UI makes (overview, findings, each finding, source files, explorer, rules...)
into one snapshot file. demo.getnyx.io serves the same Nyx version's UI files
and answers their requests from that snapshot.

Snapshot format (snapshot.bin): b"NYXSNAP1", a 4-byte big-endian header length,
the header as JSON, then the bodies, each gzip-compressed, at the offsets the
header gives:

  {"schema": 1, "nyx_version": ..., "scan_root": ..., "summary": {...},
   "entries": {"<api path>[?<sorted query>]": [status, content_type, offset, length], ...},
   "omitted": {...}}

API paths have no /api prefix. Source files are keyed "files:<path relative to
the scan root>".

Usage (Actions, or locally):

  python3 -I scripts/demo_serve_scan.py --checkout-name owner/repo   # prints the directory name

  python3 -I scripts/demo_serve_scan.py --nyx ./nyx --root /tmp/nyxdemo \\
      --source /tmp/nyxdemo/src/juice-shop --snapshot out/snapshot.bin --summary out/summary.json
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
import gzip
import struct
import time
import urllib.error
import urllib.parse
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


def run_scan(nyx: Path, root: Path, source: Path, timeout_s: float, capture=None) -> dict:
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
        result = {"scan": scan, "summary": summary, "nyx_version": health.get("version")}
        if capture is not None:
            result["snapshot"] = capture(port, scan, source)
        return result
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=20)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            os.killpg(proc.pid, signal.SIGKILL)
        log.close()


# Requests the UI makes that take no per-item parameters.
FIXED = (
    "health", "session", "overview", "overview/trends", "findings/summary", "findings/filters",
    "scans", "scans/active", "targets", "rules", "surface",
    "explorer/tree", "explorer/hotspots",
    "config", "config/raw", "config/sources", "config/sinks", "config/sanitizers", "config/terminators", "config/profiles",
    "triage", "triage/suppress", "triage/sync-status", "triage/audit",
)

# Bounds, so one scan cannot fill the website's database (D1, 500 MB on the free plan).
MAX_FINDING_DETAILS = 1500
MAX_FILES = 600
MAX_FILE_BYTES = 1_000_000
MAX_DIRS = 2000
MAX_EXPLORER_FILES = 200  # files whose symbols and per-file findings are kept
MAX_SNAPSHOT_BYTES = 24_000_000
MAGIC = b"NYXSNAP1"


def entry_key(path: str, query: dict | None = None) -> str:
    """Key of one API answer: its path without /api, then its query sorted by name."""
    if not query:
        return path
    return path + "?" + urllib.parse.urlencode(sorted((k, str(v)) for k, v in query.items()))


def fetch(port: int, path: str, timeout: float = 60) -> tuple[int, str, bytes]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:  # noqa: S310 - loopback only
            return res.status, res.headers.get("content-type", "application/json"), res.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("content-type", "application/json"), e.read()


class SnapshotWriter:
    def __init__(self) -> None:
        self.entries: dict[str, list] = {}
        self.blobs: list[bytes] = []
        self.size = 0

    def add(self, key: str, status: int, ctype: str, body: bytes) -> None:
        if key in self.entries:
            return
        gz = gzip.compress(body, compresslevel=9, mtime=0)
        self.entries[key] = [status, ctype, self.size, len(gz)]
        self.blobs.append(gz)
        self.size += len(gz)

    def full(self) -> bool:
        return self.size > MAX_SNAPSHOT_BYTES

    def write(self, out: Path, meta: dict) -> None:
        header = json.dumps({"schema": 1, **meta, "entries": self.entries}, separators=(",", ":")).encode()
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "wb") as f:
            f.write(MAGIC + struct.pack(">I", len(header)) + header)
            for b in self.blobs:
                f.write(b)


def read_snapshot(path: Path) -> tuple[dict, bytes]:
    """Header and the bodies' bytes. For tests and for checking a snapshot by hand."""
    data = path.read_bytes()
    if data[:8] != MAGIC:
        raise ValueError("not a Nyx demo snapshot")
    (n,) = struct.unpack(">I", data[8:12])
    return json.loads(data[12 : 12 + n]), data[12 + n :]


def snapshot_entry(header: dict, bodies: bytes, key: str) -> bytes:
    _, _, off, n = header["entries"][key]
    return gzip.decompress(bodies[off : off + n])


def capture_snapshot(port: int, scan: dict, source: Path) -> tuple[SnapshotWriter, dict]:
    """Ask the running `nyx serve` everything its UI can ask, within the bounds above."""
    w = SnapshotWriter()
    omitted: dict[str, int] = {}

    def api(path: str, query: dict | None = None, key: str | None = None) -> tuple[int, bytes]:
        url = "/api/" + path + ("?" + urllib.parse.urlencode(query) if query else "")
        status, ctype, body = fetch(port, url)
        w.add(key or entry_key(path, query), status, ctype, body)
        return status, body

    for path in FIXED:
        api(path)

    scan_id = scan["id"]
    for path in (f"scans/{scan_id}", f"scans/{scan_id}/logs", f"scans/{scan_id}/metrics"):
        api(path)

    # Every finding, unfiltered. The website filters, sorts and pages this list
    # the way Nyx does (src/server/routes/findings.rs).
    _, body = api("findings", {"per_page": 10000}, key="findings:all")
    findings = json.loads(body).get("findings") or []
    # This route pages at most 200 at a time, so gather every page into one list.
    page, scan_findings, total = 1, [], 0
    while True:
        status, _, body = fetch(port, f"/api/scans/{scan_id}/findings?" + urllib.parse.urlencode({"page": page, "per_page": 200}))
        if status != 200:
            break
        got = json.loads(body)
        total = int(got.get("total") or 0)
        scan_findings.extend(got.get("findings") or [])
        if not got.get("findings") or len(scan_findings) >= total or page >= 100:
            break
        page += 1
    all_scan = {"findings": scan_findings, "total": total, "page": 1, "per_page": len(scan_findings)}
    w.add(f"scans/{scan_id}/findings:all", 200, "application/json", json.dumps(all_scan, separators=(",", ":")).encode())

    # The rules list, and each rule's detail in one map.
    _, _, body = fetch(port, "/api/rules")
    details = {}
    for rule in json.loads(body):
        status, _, d = fetch(port, "/api/rules/" + urllib.parse.quote(str(rule["id"]), safe=""))
        if status == 200:
            details[str(rule["id"])] = json.loads(d)
    w.add("rules:details", 200, "application/json", json.dumps(details, separators=(",", ":")).encode())

    # Each finding's detail, highest ranked first.
    ranked = sorted(findings, key=lambda f: -(f.get("rank_score") or 0))
    root = str(source)
    files: list[str] = []
    for i, f in enumerate(ranked):
        if i >= MAX_FINDING_DETAILS or w.full():
            omitted["finding_details"] = len(ranked) - i
            break
        idx = f["index"]
        api(f"findings/{idx}")
        if f.get("target_id") and f.get("scan_id"):
            base = f"targets/{urllib.parse.quote(f['target_id'], safe='')}/scans/{urllib.parse.quote(f['scan_id'], safe='')}/findings/{idx}"
            api(base)
            api(base + "/history")
        rel = os.path.relpath(f["path"], root) if os.path.isabs(f["path"]) else f["path"]
        if not rel.startswith("..") and rel not in files:
            files.append(rel)

    # Source files: the ones with findings first, then the rest of the tree.
    for dirpath, dirnames, filenames in os.walk(source):
        dirnames.sort()
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            if rel not in files:
                files.append(rel)
    kept = 0
    for rel in files:
        if kept >= MAX_FILES or w.full():
            omitted["files"] = len(files) - kept
            break
        full = source / rel
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        status, ctype, body = fetch(port, "/api/files?" + urllib.parse.urlencode({"path": rel}))
        if status != 200:
            continue  # binary or unreadable; the UI shows its own error
        w.add("files:" + rel, status, ctype, body)
        kept += 1
        if kept <= MAX_EXPLORER_FILES:
            api("explorer/symbols", {"path": rel})
            api("explorer/findings", {"path": rel})

    # Explorer tree, directory by directory.
    queue = [""]
    seen = 0
    while queue:
        d = queue.pop(0)
        if seen >= MAX_DIRS or w.full():
            omitted["dirs"] = len(queue) + 1
            break
        status, body = api("explorer/tree", {"path": d} if d else None)
        seen += 1
        if status == 200:
            queue.extend(e["path"] for e in json.loads(body) if e.get("entry_type") == "dir")

    return w, omitted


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
    p.add_argument("--root", required=True, type=Path, help="state root for nyx serve")
    p.add_argument("--source", required=True, type=Path, help="checkout to scan, normally ROOT/src/NAME")
    p.add_argument("--snapshot", required=True, type=Path)
    p.add_argument("--summary", required=True, type=Path)
    p.add_argument("--timeout", type=float, default=900)
    a = p.parse_args(argv)
    root, source = a.root.resolve(), a.source.resolve()
    if not source.is_dir():
        print(f"no source tree at {source}", file=sys.stderr)
        return 2
    try:
        result = run_scan(a.nyx.resolve(), root, source, a.timeout, capture=capture_snapshot)
    except ScanError as exc:
        print(f"scan failed: {exc}", file=sys.stderr)
        log = root / "serve.log"
        if log.exists():
            print(log.read_text()[-4000:], file=sys.stderr)
        return 1
    doc = summarize(result)
    writer, omitted = result["snapshot"]
    writer.write(a.snapshot, {"nyx_version": doc["nyx_version"], "scan_root": str(source), "summary": doc, "omitted": omitted})
    a.summary.parent.mkdir(parents=True, exist_ok=True)
    a.summary.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"scan {doc['scan_id']}: {doc['findings']['total']} findings in {doc['files_scanned']} files, {doc['duration_s']}s")
    print(f"snapshot: {len(writer.entries)} answers, {writer.size // 1024} KiB" + (f", left out {omitted}" if omitted else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
