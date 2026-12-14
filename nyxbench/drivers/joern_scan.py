"""Run ``joern-scan`` once per language present under a directory.

joern-scan builds one code property graph with one frontend, so a directory
with C, Java and PHP files is scanned three times, each with ``--language``
and every security query the pinned query database holds for that language
(``--names``). Results are merged into one JSON document::

    {"results": [{"file", "line", "query", "title", "score", "method"}], "languages": [...]}

The query database is installed from a pinned zip on first use. The driver
uses only the standard library and is run with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# joern-scan language -> file suffixes that the pinned frontend reads by default.
LANGS = {
    "c": (".c", ".cc", ".cpp", ".cxx", ".cp", ".ccm", ".cxxm", ".c++m",
          ".h", ".hpp", ".hh", ".hp", ".hxx", ".h++", ".tcc"),
    "java": (".java",),
    "php": (".php",),
}
# Query-database language for each frontend language.
QUERY_LANG = {"c": "c", "java": "java", "php": "php"}
RESULT = re.compile(r"^Result: (?P<score>[0-9.]+) : (?P<title>.*): (?P<file>[^:\n]+):(?P<line>-?\d+):(?P<method>.*)$")


def _jvm(heap: str) -> list[str]:
    # The same JVM options the joern-scan wrapper script passes.
    return [f"-J-Xmx{heap}", "-J-XX:+UseG1GC", "-J-XX:CompressedClassSpaceSize=128m", "-J-XX:+UseStringDeduplication"]


def ensure_querydb(home: Path, querydb_zip: str) -> None:
    if any(p.name.startswith("joernext-querydb") for p in (home / "lib").iterdir()):
        return
    subprocess.run([str(home / "joern"), "--add-plugin", querydb_zip], check=True, cwd=str(home))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--joern-home", required=True)
    ap.add_argument("--querydb", required=True, help="pinned querydb.zip")
    ap.add_argument("--depth", type=int, required=True)
    ap.add_argument("--heap", default="8g")
    ap.add_argument("--c-include", action="append", default=[], help="header search directory for c2cpg")
    ap.add_argument("--java-classpath", default="", help="jars javasrc2cpg may use for type information")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("root")
    a = ap.parse_args()
    home = Path(a.joern_home).resolve()
    root = Path(a.root).resolve()
    work = Path(a.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    ensure_querydb(home, a.querydb)

    dump = work / "querydb.json"
    subprocess.run([str(home / "bin" / "joern-scan"), *_jvm(a.heap), "--dump-to", str(dump)], check=True, cwd=str(work), stdout=subprocess.DEVNULL)
    queries = json.loads(dump.read_text())
    present = {s for p in root.rglob("*") if p.is_file() for s in [p.suffix.lower()]}
    results: list[dict] = []
    ran: list[str] = []
    status = 0
    for lang, suffixes in LANGS.items():
        if not present & set(suffixes):
            continue
        qs = [q for q in queries if q["language"] == QUERY_LANG[lang] and "metrics" not in q["tags"]]
        if not qs:
            continue
        by_title = {q["title"]: q["name"] for q in qs}
        argv = [str(home / "bin" / "joern-scan"), *_jvm(a.heap), str(root), "--language", lang, "--overwrite", "--depth", str(a.depth), "--names", ",".join(q["name"] for q in qs)]
        if lang == "c":
            argv += ["--frontend-args", "--with-include-auto-discovery"]
            for path in a.c_include:
                argv += ["--include", path]
        elif lang == "java":
            jars = [j for j in a.java_classpath.split(os.pathsep) if j.endswith(".jar")]
            if jars:
                argv += ["--frontend-args", "--inference-jar-paths", ",".join(jars)]
        proc = subprocess.run(argv, cwd=str(work), capture_output=True, text=True)
        sys.stderr.write(proc.stderr[-4000:])
        if proc.returncode != 0:
            print(f"joern-scan --language {lang} exited {proc.returncode}", file=sys.stderr)
            status = proc.returncode
            continue
        ran.append(lang)
        for line in proc.stdout.splitlines():
            m = RESULT.match(line.strip())
            if not m:
                continue
            path = m.group("file")
            if not os.path.isabs(path):
                path = str(root / path)
            results.append(
                {
                    "file": path,
                    "line": int(m.group("line")),
                    "query": by_title.get(m.group("title"), m.group("title")),
                    "title": m.group("title"),
                    "score": float(m.group("score")),
                    "method": m.group("method").split("<duplicate>")[0],
                }
            )
    results.sort(key=lambda r: (r["file"], r["line"], r["query"]))
    Path(a.out).write_text(json.dumps({"languages": ran, "results": results}))
    return status


if __name__ == "__main__":
    sys.exit(main())
