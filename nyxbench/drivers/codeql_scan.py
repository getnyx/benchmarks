"""Run CodeQL once per language present under a directory.

For each CodeQL language with files under ROOT the driver creates a database
and analyses it with that language's ``security-extended`` query suite from the
bundle, then merges the SARIF results into one JSON document::

    {"results": [{"file", "line", "rule", "message", "tags", "severity"}],
     "languages": {lang: "ok" | "failed: ..."}}

Databases are built the way CodeQL supports best for each language:

* Java: a traced ``javac`` build against the dataset's resolved classpath when
  one is given (``--java-classpath``), otherwise ``--build-mode none``.
* Go: CodeQL's autobuilder, offline, with the same Go settings as gosec.
* C/C++, C#, JavaScript/TypeScript, Python, Ruby, Rust: ``--build-mode none``.

The driver uses only the standard library and is run with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

LANGS = {
    "cpp": (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"),
    "csharp": (".cs",),
    "go": (".go",),
    "java": (".java",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    "python": (".py",),
    "ruby": (".rb",),
    "rust": (".rs",),
}
SKIP_DIRS = {".git", "node_modules"}


def files_by_suffix(root: Path) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            out.setdefault(p.suffix.lower(), []).append(p)
    return out


def run(argv: list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, env={**os.environ, **(env or {})}, cwd=cwd)
    sys.stderr.write(f"$ {shlex.join(argv)}\n{proc.stderr[-3000:]}\n")
    return proc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--codeql", required=True)
    ap.add_argument("--threads", type=int, default=0)
    ap.add_argument("--ram", type=int, default=0, help="MB, 0 = CodeQL's default")
    ap.add_argument("--java-classpath", default="")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("root")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    work = Path(a.work).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    by_suffix = files_by_suffix(root)
    common = [f"--threads={a.threads}"] + ([f"--ram={a.ram}"] if a.ram else [])
    results: list[dict] = []
    status: dict[str, str] = {}
    for lang, suffixes in LANGS.items():
        files = [f for s in suffixes for f in by_suffix.get(s, [])]
        if not files:
            continue
        db = work / f"db-{lang}"
        env: dict[str, str] = {}
        create = [a.codeql, "database", "create", str(db), f"--language={lang}", f"--source-root={root}", "--overwrite", *common]
        if lang == "java" and a.java_classpath:
            classes = work / "javac-classes"
            classes.mkdir()
            srclist = work / "javac-sources.txt"
            srclist.write_text("\n".join(shlex.quote(str(f)) for f in sorted(files)) + "\n")
            javac = ["javac", "-nowarn", "-proc:none", "-encoding", "UTF-8", "-J-Xmx4g", "-cp", a.java_classpath, "-d", str(classes), f"@{srclist}"]
            create.append(f"--command={shlex.join(javac)}")
        elif lang == "go":
            gocache = work / "go"
            env = {"GOCACHE": str(gocache / "build"), "GOPATH": str(gocache / "path"), "GOFLAGS": "-mod=mod", "GOPROXY": "off", "GOTOOLCHAIN": "local", "GO111MODULE": "auto"}
            create.append("--build-mode=autobuild")
        else:
            create.append("--build-mode=none")
        proc = run(create, env, cwd=str(work))
        if proc.returncode != 0:
            status[lang] = f"failed: database create exited {proc.returncode}"
            continue
        sarif = work / f"{lang}.sarif"
        suite = f"codeql/{lang}-queries:codeql-suites/{lang}-security-extended.qls"
        proc = run([a.codeql, "database", "analyze", str(db), suite, "--format=sarif-latest", f"--output={sarif}", "--no-sarif-add-snippets", *common], cwd=str(work))
        if proc.returncode != 0 or not sarif.exists():
            status[lang] = f"failed: database analyze exited {proc.returncode}"
            continue
        status[lang] = "ok"
        doc = json.loads(sarif.read_text())
        for r in doc.get("runs", []):
            rules: dict[str, dict] = {}
            for comp in [r.get("tool", {}).get("driver", {}), *r.get("tool", {}).get("extensions", [])]:
                for rule in comp.get("rules", []) or []:
                    rules[rule.get("id", "")] = rule
            base = {k: v.get("uri", "") for k, v in (r.get("originalUriBaseIds") or {}).items()}
            for res in r.get("results", []):
                locs = res.get("locations") or []
                if not locs:
                    continue
                pl = locs[0].get("physicalLocation", {})
                art = pl.get("artifactLocation", {})
                uri = art.get("uri", "")
                if art.get("uriBaseId") in base and not uri.startswith("file:"):
                    uri = base[art["uriBaseId"]].rstrip("/") + "/" + uri
                if uri.startswith("file://"):
                    uri = uri[len("file://"):]
                rule = rules.get(res.get("ruleId", ""), {})
                props = rule.get("properties", {})
                results.append(
                    {
                        "file": uri,
                        "line": int(pl.get("region", {}).get("startLine") or 0),
                        "rule": res.get("ruleId", ""),
                        "message": (res.get("message") or {}).get("text", "")[:500],
                        "tags": props.get("tags", []),
                        "severity": props.get("security-severity") or props.get("problem.severity") or "",
                        "level": res.get("level") or rule.get("defaultConfiguration", {}).get("level", ""),
                    }
                )
        shutil.rmtree(db, ignore_errors=True)
    results.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    Path(a.out).write_text(json.dumps({"languages": status, "results": results}))
    failed = [k for k, v in status.items() if v != "ok"]
    # A language that could not be analysed fails the suite rather than
    # silently scoring as "nothing found".
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
