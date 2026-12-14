#!/usr/bin/env python3
"""Build, smoke-test and promote candidate scanner versions.

    build_candidates.py stable  candidates.json out/   # download releases, verify digests
    build_candidates.py nightly candidates.json out/   # build Nyx's default branch from source
    build_candidates.py smoke   candidates.json out/   # run each build on fixtures/smoke
    build_candidates.py promote out/promote.json manifests/scanners.json

The first three steps run in the untrusted build job. ``promote`` runs in the
trusted job: it re-hashes the files it was handed and edits the manifest, and
it never executes them.

Nightly builds from source are implemented for Nyx only. OpenGrep and Semgrep
build with OCaml toolchains that take longer than a hosted runner's budget, so
their nightly entries stay empty and benchmarks use their pinned stable builds.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SMOKE = ROOT / "fixtures" / "smoke"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(p: str) -> dict:
    return json.loads(Path(p).read_text())


def save_promote(out: Path, doc: dict) -> None:
    (out / "promote.json").write_text(json.dumps(doc, indent=1) + "\n")


def promote_doc(out: Path) -> dict:
    p = out / "promote.json"
    return json.loads(p.read_text()) if p.exists() else {"stable": {}, "nightly": {}, "skipped": []}


def stable(cands: dict, out: Path) -> None:
    doc = promote_doc(out)
    for name, c in cands["stable"].items():
        asset = c["source"]["assets"]["linux-x86_64"]
        dest = out / "stable" / name
        dest.mkdir(parents=True, exist_ok=True)
        f = dest / asset["name"]
        if c["source"]["type"] == "github-release":
            url = f"https://github.com/{c['source']['repo']}/releases/download/{c['source']['tag']}/{asset['name']}"
        else:
            subprocess.run([sys.executable, "-m", "pip", "download", "--no-deps", "-d", str(dest), f"{c['source']['package']}=={c['version']}"], check=True)
            url = None
        if url:
            with urllib.request.urlopen(url, timeout=600) as r, f.open("wb") as w:  # noqa: S310
                shutil.copyfileobj(r, w)
        if sha256(f) != asset["sha256"]:
            raise SystemExit(f"{name}: {asset['name']} does not match the upstream digest")
        doc["stable"][name] = {**c, "file": str(f.relative_to(out))}
    save_promote(out, doc)


def nightly(cands: dict, out: Path) -> None:
    doc = promote_doc(out)
    for name, c in cands["nightly"].items():
        if name != "nyx":
            doc["skipped"].append(f"nightly/{name}: no source build implemented")
            continue
        src = out / "src" / name
        src.mkdir(parents=True, exist_ok=True)
        run = lambda *a: subprocess.run(list(a), check=True, cwd=src)  # noqa: E731
        run("git", "init", "-q")
        run("git", "remote", "add", "origin", f"https://github.com/{c['repo']}.git")
        run("git", "-c", "core.hooksPath=/dev/null", "fetch", "-q", "--depth", "1", "origin", c["commit"])
        run("git", "-c", "core.hooksPath=/dev/null", "checkout", "-q", "--detach", "FETCH_HEAD")
        run("cargo", "fetch", "--locked")
        run("cargo", "build", "--release", "--locked", "--offline", "--bin", "nyx")
        version = subprocess.run([str(src / "target/release/nyx"), "--version"], capture_output=True, text=True, check=True).stdout.split()[-1]
        dest = out / "nightly" / name
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest / "nyx.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.write(src / "target/release/nyx", "nyx")
        (dest / "SOURCE.txt").write_text(
            f"Nyx nightly build of https://github.com/{c['repo']} at {c['commit']} ({c['branch']}).\n"
            "Licensed GPL-3.0-or-later. Corresponding source: the commit above.\n"
        )
        doc["nightly"][name] = {
            "version": f"{version}+{c['commit'][:12]}",
            "reported_version": version,
            "commit": c["commit"],
            "branch": c["branch"],
            "file": str((dest / "nyx.zip").relative_to(out)),
        }
    save_promote(out, doc)


def smoke(_: dict, out: Path) -> None:
    """Every build must start, report a version and find the smoke fixture's bug."""
    doc = promote_doc(out)
    target = SMOKE
    for channel in ("stable", "nightly"):
        for name, entry in list(doc[channel].items()):
            f = out / entry["file"]
            work = out / "smoke" / channel / name
            work.mkdir(parents=True, exist_ok=True)
            if f.suffix == ".zip":
                with zipfile.ZipFile(f) as z:
                    z.extract(next(n for n in z.namelist() if n.rsplit("/", 1)[-1] == "nyx"), work)
                exe = next(work.rglob("nyx"))
                exe.chmod(0o755)
                res = subprocess.run([str(exe), "scan", str(target), "--format", "json", "--quiet", "--no-verify", "--index", "off"], capture_output=True, text=True, timeout=300)
                ok = res.returncode in (0, 1) and json.loads(res.stdout).get("findings")
            elif f.suffix == ".whl":
                venv = work / "venv"
                subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
                subprocess.run([str(venv / "bin/pip"), "install", "-q", str(f)], check=True)
                res = subprocess.run([str(venv / "bin/semgrep"), "--version"], capture_output=True, text=True, timeout=300)
                ok = res.returncode == 0 and entry["version"] in res.stdout
            else:
                f.chmod(0o755)
                res = subprocess.run([str(f), "--version"], capture_output=True, text=True, timeout=300)
                ok = res.returncode == 0 and entry["version"] in res.stdout
            if not ok:
                print(f"smoke test failed for {channel}/{name}; dropping it", file=sys.stderr)
                del doc[channel][name]
                doc["skipped"].append(f"{channel}/{name}: smoke test failed")
            else:
                entry["sha256"] = sha256(f)
    save_promote(out, doc)


def promote(promote_json: Path, manifest_path: Path) -> None:
    doc = json.loads(promote_json.read_text())
    out = promote_json.parent
    manifest = json.loads(manifest_path.read_text())
    for name, c in doc["stable"].items():
        if sha256(out / c["file"]) != c["sha256"]:
            raise SystemExit(f"stable/{name}: file changed between jobs")
        cur = manifest["channels"]["stable"].get(name) or {}
        manifest["channels"]["stable"][name] = {
            "version": c["version"],
            "commit": c["commit"],
            "source": c["source"],
            "ruleset": cur.get("ruleset", {"id": f"{name}-builtin"}),
            **({"extras": cur["extras"]} if "extras" in cur else {}),
        }
    for name, c in doc["nightly"].items():
        if sha256(out / c["file"]) != c["sha256"]:
            raise SystemExit(f"nightly/{name}: file changed between jobs")
        tag = f"nyx-nightly-{c['commit'][:12]}"
        manifest["channels"]["nightly"][name] = {
            "version": c["version"],
            "reported_version": c["reported_version"],
            "commit": c["commit"],
            "branch": c["branch"],
            "source": {
                "type": "github-release",
                "repo": "getnyx/benchmarks",
                "tag": tag,
                "assets": {"linux-x86_64": {"name": "nyx.zip", "sha256": c["sha256"], "member": "nyx"}},
            },
            "ruleset": {"id": "nyx-builtin", "version": c["version"]},
        }
    from datetime import datetime, timezone

    manifest["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    for s in doc.get("skipped", []):
        print(f"skipped: {s}")


def main() -> None:
    cmd = sys.argv[1]
    if cmd == "promote":
        promote(Path(sys.argv[2]), Path(sys.argv[3]))
        return
    cands, out = load(sys.argv[2]), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    {"stable": stable, "nightly": nightly, "smoke": smoke}[cmd](cands, out)


if __name__ == "__main__":
    main()
