"""Run Atom's security analyses for each labelled frontend in one suite."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


REQUIRED_TOOLS = {"js": ("astgen",), "php": ("php", "phpastgen"), "ruby": ("ruby", "rbastgen")}


def chunks(path: Path):
    """Atom writes the base array and then numbered sibling chunks."""
    yield json.loads(path.read_bytes())
    for chunk in sorted(path.parent.glob(f"{path.stem}_*.json")):
        yield json.loads(chunk.read_bytes())


def scan(args: argparse.Namespace, work: Path) -> dict:
    result = {"reachables": [], "memory_safety": [], "parse_reports": {}}
    for language in args.language:
        for tool in REQUIRED_TOOLS.get(language, ()):
            if not shutil.which(tool):
                raise ValueError(f"Atom's {language} frontend needs {tool} on PATH")

        graph = work / f"{language}.atom"
        diagnostics = work / f"{language}-parse.json"
        executable = args.java_atom if language == "java" and args.java_atom else args.atom
        env = None
        if language == "java" and args.java_atom and (java_home := os.environ.get("NYXBENCH_ATOM_JAVA_HOME")):
            env = {**os.environ, "JAVA_HOME": java_home}
        common = ["-l", language, "-o", str(graph), "--cache", "none", "--no-ast-cache", "--no-build-tools"]
        frontend = ["--exclude-regex", "(?!)", "--parse-report", str(diagnostics)]
        if language == "c":
            if args.edga:
                frontend.extend(["--c-frontend", "edg-fallback", "--edga-path", args.edga])
            for path in args.include:
                frontend.extend(["--include-path", path])
        if language == "java" and args.java_jars:
            frontend.extend(["--frontend-args", f"inference-jar-paths={args.java_jars}"])

        reachables = work / f"{language}-reachables.json"
        subprocess.run([executable, "reachables", *common, *frontend, "-s", str(reachables), args.root], check=True, env=env)
        result["parse_reports"][language] = json.loads(diagnostics.read_bytes())
        result["reachables"].extend(flow for chunk in chunks(reachables) for flow in chunk)

        if language == "js":
            # The JS frontend already tags XSS. The default sink list can miss
            # these nodes when they have no other sink tag. Keep the default
            # pass and query this built-in tag over the same graph as well.
            xss = work / "js-xss.json"
            subprocess.run([args.atom, "reachables", *common, "--reuse-atom", "--sink-tag", "xss", "-s", str(xss), args.root], check=True)
            result["reachables"].extend(flow for chunk in chunks(xss) for flow in chunk)
        if language == "c":
            memory = work / "c-memory.json"
            subprocess.run([args.atom, "memory-safety", *common, "--reuse-atom", "--format", "json", "-s", str(memory), args.root], check=True)
            result["memory_safety"] = json.loads(memory.read_bytes())
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--atom", required=True)
    parser.add_argument("--java-atom", help="Atom JVM launcher for the Java source frontend")
    parser.add_argument("--language", action="append", required=True)
    parser.add_argument("--edga", help="Verified edga binary used with CDT fallback")
    parser.add_argument("--include", action="append", default=[])
    parser.add_argument("--java-jars", default="")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("root")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="atom-", dir=args.out.parent) as tmp:
            result = scan(args, Path(tmp))
        args.out.write_text(json.dumps(result, separators=(",", ":")))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"atom: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
