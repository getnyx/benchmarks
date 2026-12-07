"""Obtain pinned scanner builds and rulesets, and check what they are.

Artifacts come from their upstream sources (GitHub Releases, PyPI). The harness
verifies each download against the SHA-256 recorded in
``manifests/scanners.json`` before it is executed. A local override (a binary
you built yourself) is allowed for development, but the bundle records it as
``local-override`` with its own digest, so it can never pass for a pinned build.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

from .adapters.base import ScannerArtifact, file_sha256, tree_digest


class ArtifactError(Exception):
    pass


def platform_key() -> str:
    machine = os.uname().machine.lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    return f"{sys.platform.replace('linux', 'linux')}-{arch}".replace("darwin", "macos")


def load_manifest(path: Path) -> dict:
    doc = json.loads(path.read_text())
    if doc.get("schema_version") != "1":
        raise ArtifactError(f"unsupported manifest schema in {path}")
    return doc


def _download(url: str, dest: Path, token: str | None = None) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "nyxbench"})
    if token and url.startswith("https://github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as out:  # noqa: S310 - fixed https hosts
        shutil.copyfileobj(resp, out)


def _verify(path: Path, expected: str) -> None:
    actual = file_sha256(path).removeprefix("sha256:")
    if actual != expected.removeprefix("sha256:"):
        raise ArtifactError(f"checksum mismatch for {path.name}: expected {expected}, got {actual}")


def obtain(scanner: str, entry: dict, channel: str, cache: Path, override: str | None = None) -> tuple[ScannerArtifact, float]:
    """Return a ready-to-run artifact and the seconds spent installing it."""
    t0 = time.monotonic()
    if override:
        exe = Path(override).resolve()
        if not exe.is_file():
            raise ArtifactError(f"override for {scanner} not found: {exe}")
        art = ScannerArtifact(scanner, entry.get("version", "unknown"), channel, str(exe), "local-override", entry.get("commit"), file_sha256(exe))
        return art, time.monotonic() - t0

    src = entry["source"]
    asset = src["assets"].get(platform_key())
    if not asset:
        raise ArtifactError(f"{scanner} {entry['version']} has no asset for {platform_key()}")
    dest_dir = cache / scanner / entry["version"]
    dest_dir.mkdir(parents=True, exist_ok=True)
    blob = dest_dir / asset["name"]
    if src["type"] == "github-release":
        url = f"https://github.com/{src['repo']}/releases/download/{src['tag']}/{asset['name']}"
        if not blob.exists():
            _download(url, blob, os.environ.get("NYXBENCH_GITHUB_TOKEN"))
        _verify(blob, asset["sha256"])
        if blob.suffix == ".zip":
            member = asset.get("member", scanner)
            exe = dest_dir / member
            with zipfile.ZipFile(blob) as zf:
                names = [n for n in zf.namelist() if n.rsplit("/", 1)[-1] == member and not n.endswith("/")]
                if len(names) != 1:
                    raise ArtifactError(f"{asset['name']}: expected one '{member}' entry, found {len(names)}")
                info = zf.getinfo(names[0])
                if info.file_size > 512 * 1024 * 1024:
                    raise ArtifactError("refusing to extract an executable over 512 MiB")
                with zf.open(info) as src_fh, open(exe, "wb") as out:
                    shutil.copyfileobj(src_fh, out)
        else:
            exe = blob
        exe.chmod(0o755)
        art = ScannerArtifact(scanner, entry["version"], channel, str(exe), url, entry.get("commit"), "sha256:" + asset["sha256"])
    elif src["type"] == "pypi":
        venv = dest_dir / "venv"
        if not (venv / "bin" / scanner).exists():
            wheel_dir = dest_dir / "wheels"
            wheel_dir.mkdir(exist_ok=True)
            pip = [sys.executable, "-m", "pip"]
            subprocess.run([*pip, "download", "--no-deps", "-d", str(wheel_dir), f"{src['package']}=={src['version']}"], check=True)
            _verify(wheel_dir / asset["name"], asset["sha256"])
            subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
            subprocess.run([str(venv / "bin" / "pip"), "install", "--quiet", str(wheel_dir / asset["name"])], check=True)
        exe = venv / "bin" / scanner
        art = ScannerArtifact(scanner, entry["version"], channel, str(exe), f"pypi:{src['package']}=={src['version']}", entry.get("commit"), "sha256:" + asset["sha256"])
    else:
        raise ArtifactError(f"unknown source type {src['type']!r}")
    return art, time.monotonic() - t0


def git_head(path: Path) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip()


def attach_ruleset(art: ScannerArtifact, entry: dict, root: str | None, allow_unpinned: bool) -> None:
    rs = entry.get("ruleset") or {}
    if "repo" not in rs:  # built into the scanner
        art.ruleset = {"id": rs.get("id", "builtin"), "version": rs.get("version"), "digest": art.sha256, "source": "built-in"}
        return
    if not root:
        raise ArtifactError(f"{art.scanner} needs a checkout of {rs['repo']} (pass --ruleset {art.scanner}=PATH)")
    p = Path(root).resolve()
    head = git_head(p)
    pinned = head == rs["commit"]
    if not pinned and not allow_unpinned:
        raise ArtifactError(f"{rs['repo']} checkout is at {head}, manifest pins {rs['commit']}")
    yamls = [q for q in p.rglob("*.y*ml") if ".git" not in q.parts]
    art.ruleset = {
        "id": rs["id"],
        "source": f"https://github.com/{rs['repo']}",
        "commit": head,
        "pinned": pinned,
        "license": rs.get("license"),
        "digest": tree_digest(yamls, p),
        "path": str(p),
    }


def dataset_digest(root: Path) -> str:
    h = hashlib.sha256()
    head = git_head(root)
    h.update((head or "no-git").encode())
    return "sha256:" + h.hexdigest()
