"""Resolve the newest upstream versions of every scanner.

``python -m nyxbench.resolve --out manifests/candidates.json`` asks GitHub and
PyPI what the latest stable release and the latest default-branch commit of
each scanner are. It never edits ``manifests/scanners.json``: candidates are
promoted only by build-scanners.yml, after the build and smoke tests pass.

The default branch is read from the repository, not assumed to be ``main``
(getnyx/nyx uses ``master``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

UPSTREAMS = {
    "nyx": {"repo": "getnyx/nyx", "type": "github-release", "asset": "nyx-x86_64-unknown-linux-gnu.zip", "member": "nyx"},
    "opengrep": {"repo": "opengrep/opengrep", "type": "github-release", "asset": "opengrep_linux_x86"},
    "semgrep": {"repo": "semgrep/semgrep", "type": "pypi", "package": "semgrep", "wheel_platform": "manylinux", "wheel_arch": "x86_64"},
}


def _get(url: str, accept: str = "application/vnd.github+json") -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "nyxbench-resolve", "X-GitHub-Api-Version": "2022-11-28"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 - fixed hosts
        return resp.read()


def _json(url: str) -> dict:
    return json.loads(_get(url))


def _sha256_of(url: str) -> str:
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": "nyxbench-resolve"})
    with urllib.request.urlopen(req, timeout=600) as resp:  # noqa: S310
        for chunk in iter(lambda: resp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_branch_head(repo: str) -> dict:
    meta = _json(f"https://api.github.com/repos/{repo}")
    branch = meta["default_branch"]
    commit = _json(f"https://api.github.com/repos/{repo}/commits/{branch}")
    return {"branch": branch, "commit": commit["sha"], "committed_at": commit["commit"]["committer"]["date"]}


def latest_release(name: str, up: dict) -> dict:
    if up["type"] == "github-release":
        rel = _json(f"https://api.github.com/repos/{up['repo']}/releases/latest")
        tag = rel["tag_name"]
        commit = _json(f"https://api.github.com/repos/{up['repo']}/commits/{tag}")["sha"]
        asset = next((a for a in rel["assets"] if a["name"] == up["asset"]), None)
        if asset is None:
            raise RuntimeError(f"{name} {tag}: release has no asset {up['asset']}")
        digest = (asset.get("digest") or "").removeprefix("sha256:") or _sha256_of(asset["browser_download_url"])
        linux = {"name": up["asset"], "sha256": digest}
        if "member" in up:
            linux["member"] = up["member"]
        return {
            "version": tag.lstrip("v"),
            "commit": commit,
            "source": {"type": "github-release", "repo": up["repo"], "tag": tag, "assets": {"linux-x86_64": linux}},
        }
    if up["type"] == "pypi":
        meta = json.loads(_get(f"https://pypi.org/pypi/{up['package']}/json", accept="application/json"))
        version = meta["info"]["version"]
        wheel = next(
            (u for u in meta["urls"] if u["packagetype"] == "bdist_wheel" and up["wheel_platform"] in u["filename"] and up["wheel_arch"] in u["filename"]),
            None,
        )
        if wheel is None:
            raise RuntimeError(f"{name} {version}: no {up['wheel_platform']} {up['wheel_arch']} wheel on PyPI")
        tag = _json(f"https://api.github.com/repos/{up['repo']}/commits/v{version}")["sha"]
        return {
            "version": version,
            "commit": tag,
            "source": {"type": "pypi", "package": up["package"], "version": version, "assets": {"linux-x86_64": {"name": wheel["filename"], "sha256": wheel["digests"]["sha256"]}}},
        }
    raise ValueError(up["type"])


def changed(current: dict, candidate: dict) -> list[str]:
    out = []
    for name, cand in candidate["stable"].items():
        cur = current["channels"]["stable"].get(name) or {}
        if cand and cand.get("commit") != cur.get("commit"):
            out.append(f"stable/{name}: {cur.get('version')} -> {cand['version']}")
    for name, cand in candidate["nightly"].items():
        cur = current["channels"]["nightly"].get(name) or {}
        if cand and cand.get("commit") != cur.get("commit"):
            out.append(f"nightly/{name}: {(cur.get('commit') or 'none')[:12]} -> {cand['commit'][:12]}")
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", default="manifests/scanners.json")
    p.add_argument("--out", default="manifests/candidates.json")
    args = p.parse_args(argv)
    current = json.loads(Path(args.manifest).read_text())
    cand = {"resolved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "stable": {}, "nightly": {}, "errors": []}
    for name, up in UPSTREAMS.items():
        try:
            cand["stable"][name] = latest_release(name, up)
        except Exception as exc:  # noqa: BLE001 - record and keep going
            cand["errors"].append(f"stable/{name}: {exc}")
        try:
            cand["nightly"][name] = {"repo": up["repo"], **default_branch_head(up["repo"])}
        except Exception as exc:  # noqa: BLE001
            cand["errors"].append(f"nightly/{name}: {exc}")
    Path(args.out).write_text(json.dumps(cand, indent=1) + "\n")
    diff = changed(current, cand)
    for line in diff:
        print(line)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"changed={'true' if diff else 'false'}\n")
    for e in cand["errors"]:
        print(f"error: {e}", file=sys.stderr)
    return 1 if cand["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
