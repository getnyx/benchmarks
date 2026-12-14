"""Obtain pinned scanner builds and rulesets, and check what they are.

Artifacts come from their upstream sources (GitHub Releases, PyPI, a pinned
source commit built with cargo, Maven Central for SpotBugs plugins). The harness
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
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from http.client import HTTPException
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


def _obtain_release_asset(url: str, dest: Path, expected: str, token: str | None) -> None:
    try:
        _verify(dest, expected)
        return
    except (FileNotFoundError, ArtifactError):
        pass

    # An interrupted response can end early without raising a network error.
    # Stage each download so other runs only see it after checksum verification.
    attempts = 3
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".download-") as stage:
        tmp = Path(stage) / dest.name
        for attempt in range(1, attempts + 1):
            try:
                _download(url, tmp, token)
                _verify(tmp, expected)
            except (ArtifactError, OSError, HTTPException) as exc:
                if attempt == attempts:
                    raise ArtifactError(f"{dest.name}: download failed after {attempts} attempts: {exc}") from exc
                print(f"{dest.name}: retrying after download attempt {attempt} failed ({exc})", file=sys.stderr)
                time.sleep(attempt)
            else:
                os.replace(tmp, dest)
                return


def obtain(scanner: str, entry: dict, channel: str, cache: Path, override: str | None = None) -> tuple[ScannerArtifact, float]:
    """Return a ready-to-run artifact and the seconds spent installing it."""
    t0 = time.monotonic()
    if override:
        exe = Path(override).resolve()
        if not exe.is_file():
            raise ArtifactError(f"override for {scanner} not found: {exe}")
        art = ScannerArtifact(scanner, entry.get("version"), channel, str(exe), "local-override", entry.get("commit"), file_sha256(exe))
        supplemental = [extra for extra in entry.get("extras", []) if extra.get("supplemental_ruleset")]
        _obtain_extras(art, supplemental, cache / scanner / (art.version or "local"))
        return art, time.monotonic() - t0

    src = entry["source"]
    asset = src["assets"].get(platform_key())
    if not asset:
        raise ArtifactError(f"{scanner} {entry['version']} has no asset for {platform_key()}")
    dest_dir = cache / scanner / entry["version"]
    dest_dir.mkdir(parents=True, exist_ok=True)
    if src["type"] == "github-release":
        blob = dest_dir / asset["name"]
        url = f"https://github.com/{src['repo']}/releases/download/{src['tag']}/{asset['name']}"
        _obtain_release_asset(url, blob, asset["sha256"], os.environ.get("NYXBENCH_GITHUB_TOKEN"))
        if asset["name"].endswith((".tar.gz", ".tgz", ".tar.xz")):
            exe = _untar(blob, dest_dir, asset)
        elif blob.suffix == ".zip" and asset.get("tree"):
            exe = _unzip_tree(blob, dest_dir, asset)
        elif blob.suffix == ".zip":
            member = asset.get("member", scanner)
            exe = dest_dir / member
            with zipfile.ZipFile(blob) as zf:
                names = [n for n in zf.namelist() if n.rsplit("/", 1)[-1] == member and not n.endswith("/")]
                if len(names) != 1:
                    raise ArtifactError(f"{asset['name']}: expected one '{member}' entry, found {len(names)}")
                info = zf.getinfo(names[0])
                if info.file_size > 512 * 1024 * 1024:
                    raise ArtifactError("refusing to extract an executable over 512 MiB")
                # Write beside it and rename, so a copy that is running (another
                # run, a demo server) is replaced rather than written over.
                tmp = exe.with_suffix(".tmp")
                with zf.open(info) as src_fh, open(tmp, "wb") as out:
                    shutil.copyfileobj(src_fh, out)
                os.replace(tmp, exe)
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
            # Dependencies are pinned too (``pins``), so a later release of, say,
            # semgrep under njsscan cannot change results between runs.
            cmd = [str(venv / "bin" / "pip"), "install", "--quiet", str(wheel_dir / asset["name"])]
            if src.get("pins"):
                cons = dest_dir / "constraints.txt"
                cons.write_text("\n".join(src["pins"]) + "\n")
                cmd += ["-c", str(cons)]
            subprocess.run(cmd, check=True)
        exe = venv / "bin" / scanner
        art = ScannerArtifact(scanner, entry["version"], channel, str(exe), f"pypi:{src['package']}=={src['version']}", entry.get("commit"), "sha256:" + asset["sha256"])
    elif src["type"] == "cargo-git":
        # Built from a pinned commit with the lockfile it ships. Rust builds are
        # not bit-for-bit reproducible here, so the bundle records the digest of
        # the binary that actually ran next to the source commit.
        exe = dest_dir / "bin" / asset.get("member", scanner)
        if not exe.exists():
            subprocess.run(
                ["cargo", "install", "--git", f"https://github.com/{src['repo']}", "--rev", entry["commit"], "--locked", "--root", str(dest_dir), *src.get("cargo_args", [])],
                check=True,
            )
        url = f"https://github.com/{src['repo']}/tree/{entry['commit']}"
        art = ScannerArtifact(scanner, entry["version"], channel, str(exe), f"cargo-git:{url}", entry.get("commit"), file_sha256(exe))
    elif src["type"] == "cmake-git":
        # Built from a pinned commit with CMake and installed under dest_dir.
        # The bundle records the digest of the binary that actually ran.
        exe = dest_dir / "bin" / asset.get("member", scanner)
        if not exe.exists():
            build = dest_dir / "src"
            shutil.rmtree(build, ignore_errors=True)
            build.mkdir(parents=True)
            git = ["git", "-C", str(build), "-c", "core.hooksPath=/dev/null"]
            subprocess.run(git[:3] + ["init", "-q"], check=True)
            subprocess.run(git + ["fetch", "-q", "--depth", "1", f"https://github.com/{src['repo']}.git", entry["commit"]], check=True)
            subprocess.run(git + ["checkout", "-q", "--detach", "FETCH_HEAD"], check=True)
            if git_head(build) != entry["commit"]:
                raise ArtifactError(f"{scanner}: fetched commit does not match the manifest")
            out = build / "_build"
            cmake_args = [a.replace("{prefix}", str(dest_dir)) for a in src.get("cmake_args", [])]
            subprocess.run(["cmake", "-S", str(build), "-B", str(out), "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={dest_dir}", *cmake_args], check=True)
            subprocess.run(["cmake", "--build", str(out), "-j", str(os.cpu_count() or 2)], check=True)
            subprocess.run(["cmake", "--install", str(out)], check=True)
            shutil.rmtree(build, ignore_errors=True)
        url = f"https://github.com/{src['repo']}/tree/{entry['commit']}"
        art = ScannerArtifact(scanner, entry["version"], channel, str(exe), f"cmake-git:{url}", entry.get("commit"), file_sha256(exe))
    else:
        raise ArtifactError(f"unknown source type {src['type']!r}")
    _obtain_extras(art, entry.get("extras", []), dest_dir)
    plugin = entry.get("plugin")
    if plugin:
        jar = dest_dir / plugin["url"].rsplit("/", 1)[-1]
        if not jar.exists():
            _download(plugin["url"], jar)
        _verify(jar, plugin["sha256"])
        art.extra.update(plugin=str(jar), plugin_source=plugin["url"], plugin_sha256="sha256:" + plugin["sha256"].removeprefix("sha256:"))
    return art, time.monotonic() - t0


def _obtain_extras(art: ScannerArtifact, extras: list[dict], dest_dir: Path) -> None:
    for extra in extras:
        extra_asset = extra["assets"].get(platform_key()) if "assets" in extra else extra
        if not extra_asset:
            raise ArtifactError(f"{art.scanner} {art.version} extra '{extra['name']}' has no asset for {platform_key()}")
        dest_dir.mkdir(parents=True, exist_ok=True)
        name = extra["name"]
        url = extra_asset["url"]
        path = dest_dir / url.rsplit("/", 1)[-1]
        if path.exists():
            _verify(path, extra_asset["sha256"])
            if extra.get("executable"):
                path.chmod(0o755)
        else:
            with tempfile.TemporaryDirectory(dir=dest_dir, prefix=".extra-") as stage:
                tmp = Path(stage) / path.name
                _download(url, tmp)
                _verify(tmp, extra_asset["sha256"])
                if extra.get("executable"):
                    tmp.chmod(0o755)
                os.replace(tmp, path)
        archive_sha256 = extra_asset["sha256"].removeprefix("sha256:")
        digest = "sha256:" + archive_sha256
        if "member" in extra_asset or "directory" in extra_asset:
            path = _unzip_tree(path, dest_dir / name / archive_sha256, {**extra_asset, "name": path.name})
        art.extra.setdefault("extras", {})[name] = str(path)
        art.extra.setdefault("extras_sha256", {})[name] = digest
        if extra.get("ruleset"):
            art.extra["ruleset_sha256"] = digest
        if supplemental := extra.get("supplemental_ruleset"):
            art.extra.setdefault("supplemental_rulesets", {})[name] = {**supplemental, "digest": digest}


def _unzip_tree(blob: Path, dest_dir: Path, asset: dict) -> Path:
    """Extract a pinned zip and return its declared file or directory."""
    entry = Path(asset["directory"] if "directory" in asset else asset["member"])
    if entry.is_absolute() or ".." in entry.parts:
        raise ArtifactError(f"{asset['name']}: entry {str(entry)!r} escapes the archive")
    exists = Path.is_dir if "directory" in asset else Path.is_file
    out = dest_dir / "tree"
    if not out.exists():
        dest_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest_dir, prefix=".tree-") as stage:
            tmp = Path(stage) / "tree"
            with zipfile.ZipFile(blob) as zf:
                for info in zf.infolist():
                    target = (tmp / info.filename).resolve()
                    if not target.is_relative_to(tmp.resolve()):
                        raise ArtifactError(f"{asset['name']}: entry {info.filename!r} escapes the archive")
                    zf.extract(info, tmp)
                    mode = (info.external_attr >> 16) & 0o777
                    if mode and not info.is_dir():
                        target.chmod(mode)
            if not exists(tmp / entry):
                raise ArtifactError(f"{asset['name']}: no '{entry}' in the archive")
            try:
                os.replace(tmp, out)
            except OSError:
                if not out.is_dir():
                    raise
    path = out / entry
    if not exists(path):
        raise ArtifactError(f"{asset['name']}: no '{entry}' in the archive")
    return path


def _untar(blob: Path, dest_dir: Path, asset: dict) -> Path:
    """Extract a release tarball: one executable, or the whole tree (``tree``).

    ``members`` limits a tree to the listed path prefixes (the LLVM release
    holds the whole toolchain; the benchmark needs clang and its headers).
    """
    member = asset.get("member", blob.name.split("_")[0])
    with tarfile.open(blob, "r:*") as tf:
        if asset.get("tree"):
            out = dest_dir / "tree"
            if not out.exists():
                prefixes = tuple(asset.get("members") or ())
                wanted = [m for m in tf.getmembers() if not prefixes or m.name.startswith(prefixes)] if prefixes else None
                tmp = dest_dir / "tree.tmp"
                shutil.rmtree(tmp, ignore_errors=True)
                tf.extractall(tmp, members=wanted, filter="data")
                os.replace(tmp, out)
            exe = out / member
            if not exe.is_file():
                raise ArtifactError(f"{asset['name']}: no '{member}' in the archive")
            return exe
        names = [m for m in tf.getmembers() if m.isfile() and m.name.rsplit("/", 1)[-1] == member]
        if len(names) != 1:
            raise ArtifactError(f"{asset['name']}: expected one '{member}' entry, found {len(names)}")
        if names[0].size > 512 * 1024 * 1024:
            raise ArtifactError("refusing to extract an executable over 512 MiB")
        exe = dest_dir / member
        tmp = exe.with_suffix(".tmp")
        with tf.extractfile(names[0]) as src_fh, open(tmp, "wb") as out_fh:  # type: ignore[union-attr]
            shutil.copyfileobj(src_fh, out_fh)
        os.replace(tmp, exe)
        return exe


def git_head(path: Path) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip()


def attach_ruleset(art: ScannerArtifact, entry: dict, root: str | None, allow_unpinned: bool) -> None:
    rs = entry.get("ruleset") or {}
    if "repo" not in rs:  # built into the scanner
        art.ruleset = {"id": rs.get("id", "builtin"), "version": rs.get("version"), "digest": art.extra.get("ruleset_sha256") or art.extra.get("plugin_sha256") or art.sha256, "source": "built-in"}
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
    if supplemental := art.extra.get("supplemental_rulesets"):
        upstream_digest = art.ruleset["digest"]
        digests = {"upstream": upstream_digest, "supplemental": supplemental}
        combined = hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
        art.ruleset.update(digest="sha256:" + combined, upstream_digest=upstream_digest, supplemental=supplemental)


def dataset_digest(root: Path) -> str:
    h = hashlib.sha256()
    head = git_head(root)
    h.update((head or "no-git").encode())
    return "sha256:" + h.hexdigest()
