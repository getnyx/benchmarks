"""Adapters for analysers that build a program model before they report.

CodeQL, Joern and the Clang Static Analyzer each need more than one step (a
database, a code property graph, one compiler run per translation unit), so each
is driven by a small standard-library script under ``nyxbench/drivers``. The
scan time the harness measures covers every step, database creation included.

Each runs in the strongest configuration its project documents as supported,
for the languages it covers (METHODOLOGY.md, "Configuration"):

* CodeQL: the ``security-extended`` suite of the bundle's query packs, with the
  best database-build mode CodeQL supports for each language.
* Joern: ``joern-scan`` with every non-metrics query in the pinned query
  database for the language, at joern-scan's default call depth of 2.
* Clang Static Analyzer: every stable (non-alpha) checker package that applies to
  Linux code, taint checkers included, with the dataset's support headers on the
  include path.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact
from .extra import _classes, _cwes, _version_line

DRIVERS = Path(__file__).resolve().parent.parent / "drivers"


def _driver(name: str) -> list[str]:
    # -I: no current directory or user site on sys.path; the drivers import only
    # the standard library.
    return [sys.executable, "-I", str(DRIVERS / name)]


def _load(raw: bytes, scanner: str) -> dict:
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise MalformedOutput(f"{scanner} driver output is not JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise MalformedOutput(f"{scanner} driver output has no results list")
    return doc


# ------------------------------------------------------------------ CodeQL


class CodeQLAdapter(ScannerAdapter):
    """CodeQL CLI bundle with its ``security-extended`` suites.

    A result is a security finding when its rule carries the ``security`` tag;
    its CWEs come from the rule's ``external/cwe/cwe-NNN`` tags.
    """

    id = "codeql"
    name = "CodeQL"
    homepage = "https://codeql.github.com/"
    license = "GitHub CodeQL Terms and Conditions (free for OSI-licensed open source)"
    languages = ("c", "cpp", "csharp", "go", "java", "javascript", "typescript", "python", "ruby", "rust")
    uses_bytecode = True  # Java is built with the dataset's resolved classpath when given
    # CodeQL's licence allows analysis of OSI-licensed code only. Juliet is in
    # the public domain (CC0 outside the US), which is not an OSI licence, so
    # CodeQL is not run on it rather than scored as missing everything.
    excluded_datasets = {
        "juliet-c-cpp": "CodeQL's terms allow analysis only of code under an OSI-approved licence; Juliet is public domain / CC0, which is not one.",
    }

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "codeql.json"
        argv = [*_driver("codeql_scan.py"), "--codeql", artifact.executable, "--threads", str(threads), "--work", str(out_dir / "codeql-work"), "--out", str(out)]
        java_build = "build-mode none"
        bc = artifact.extra.get("bytecode")
        if bc and (Path(bc) / "classpath.txt").is_file():
            argv += ["--java-classpath", (Path(bc) / "classpath.txt").read_text().strip()]
            java_build = "traced javac build against the dataset's resolved classpath"
        argv.append(suite.scan_root)
        return Invocation(
            argv=argv,
            env={"CODEQL_ENABLE_TELEMETRY": "false"},
            output_file=str(out),
            output_on_stdout=False,
            config={
                "query_suite": "codeql/<language>-queries:codeql-suites/<language>-security-extended.qls",
                "build_mode": {"java": java_build, "go": "autobuild (offline, GOFLAGS=-mod=mod)", "other": "none"},
                "threads": threads,
                "ruleset": "codeql-bundle",
            },
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _load(raw, self.id)
        out = []
        for r in doc["results"]:
            tags = [str(t) for t in r.get("tags") or []]
            cwes = _cwes(*[t for t in tags if t.lower().startswith("external/cwe/")])
            try:
                score = float(r.get("severity") or 0)
                sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"
            except ValueError:
                sev = {"error": "high", "warning": "medium", "recommendation": "low"}.get(str(r.get("severity")), "info")
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(r.get("rule", "")),
                    path=rel_posix(str(r.get("file", "")), suite.scan_root),
                    line=int(r.get("line") or 0),
                    severity=sev,
                    message=str(r.get("message") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    security="security" in tags,
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        m = re.search(r"release (\d+\.\d+\.\d+)", _version_line([artifact.executable, "version"]))
        return m.group(1) if m else "unknown"


# ------------------------------------------------------------------ Joern

# CWE for each security query in the Joern query database (querydb 4.0.705).
# Joern queries carry tags but no CWE; this table is the published mapping.
JOERN_QUERY_CWES: dict[str, tuple[int, ...]] = {
    # C / C++
    "call-to-gets": (242,),
    "call-to-getwd": (676,),
    "call-to-scanf": (120,),
    "call-to-strcat": (120,),
    "call-to-strcpy": (120,),
    "call-to-strtok": (676,),
    "constant-array-access-no-check": (129,),
    "copy-loop": (120,),
    "file-operation-race": (367,),
    "format-controlled-printf": (134,),
    "free-field-no-reassign": (415,),
    "free-follows-value-reuse": (416,),
    "free-returned-value": (416,),
    "malloc-memcpy-int-overflow": (680,),
    "setgid-without-setgroups": (250,),
    "setuid-without-setgid": (250,),
    "signed-left-shift": (758,),
    "socket-send": (252,),
    "strlen-truncation": (197,),
    "strncpy-no-null-term": (170,),
    "unchecked-read-recv-malloc": (252,),
    # Java
    "call-to-exec": (78,),
    "ineffective-certificate-check": (295,),
    "low-pbe-key-iterations": (916,),
    "Spring-Expression-Language-Injection": (917,),
    "sql-injection": (89,),
    "unsafe-crypto-hash-algo": (328,),
    "xss-servlet": (79,),
    # PHP
    "magic-hash": (697,),
    "php-sql-injection": (89,),
    "phpjoern_cmdi": (77, 78),
    "phpjoern_codei": (94,),
    "phpjoern_sqli": (89,),
    "phpjoern_uuf": (434,),
    "phpjoern_xss": (79,),
    "shell-exec": (78,),
    "twig-template-injection": (1336,),
}


class JoernAdapter(ScannerAdapter):
    """Joern's ``joern-scan`` with every security query for the language."""

    id = "joern"
    name = "Joern"
    homepage = "https://joern.io/"
    license = "Apache-2.0"
    # The query database has no queries for Python, JavaScript, Go, Rust or
    # Ruby, so Joern reports nothing there by construction; those cases are
    # SKIP rather than misses.
    languages = ("c", "cpp", "java", "php")
    uses_bytecode = True  # the dataset's resolved classpath gives javasrc2cpg types
    DEPTH = 2  # joern-scan's default; 4 changed no finding in our checks (METHODOLOGY.md)

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "joern.json"
        home = Path(artifact.executable).resolve().parent
        querydb = artifact.extra.get("extras", {}).get("querydb")
        if not querydb:
            raise ValueError("joern needs its pinned query database (manifest extras.querydb)")
        argv = [*_driver("joern_scan.py"), "--joern-home", str(home), "--querydb", querydb, "--depth", str(self.DEPTH), "--heap", "10g", "--work", str(out_dir / "joern-work"), "--out", str(out)]
        for path in suite.support_dirs:
            argv += ["--c-include", path]
        bc = artifact.extra.get("bytecode")
        if bc and (Path(bc) / "classpath.txt").is_file():
            argv += ["--java-classpath", (Path(bc) / "classpath.txt").read_text().strip()]
        argv.append(suite.scan_root)
        return Invocation(
            argv=argv,
            env={},
            output_file=str(out),
            output_on_stdout=False,
            config={
                "args": ["--language <per language>", "--overwrite", "--depth", str(self.DEPTH), "--names <all non-metrics queries for the language>"],
                "c_frontend_args": ["--with-include-auto-discovery"] + (["--include <dataset support headers>"] if suite.support_dirs else []),
                "java_types": "dataset classpath (--inference-jar-paths)" if bc else "source only",
                "threads": threads,
                "ruleset": "joern-querydb",
                "querydb_sha256": artifact.extra.get("extras_sha256", {}).get("querydb"),
            },
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _load(raw, self.id)
        out = []
        for r in doc["results"]:
            cwes = JOERN_QUERY_CWES.get(str(r.get("query")), ())
            score = float(r.get("score") or 0)
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(r.get("query", "")),
                    path=rel_posix(str(r.get("file", "")), suite.scan_root),
                    line=int(r.get("line") or 0),
                    severity="high" if score >= 7 else "medium" if score >= 4 else "low",
                    message=str(r.get("title") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        m = re.search(r"Version: `([^`]+)`", _version_line([str(Path(artifact.executable).resolve().parent / "bin" / "joern-scan"), "--help"]))
        return m.group(1) if m else "unknown"


# ------------------------------------------------------------------ Clang SA

# Stable checker packages that apply to Linux C/C++ code. alpha.* is
# experimental, debug.* is for analyzer developers, and osx/fuchsia/webkit
# target other platforms. Cross-translation-unit analysis is left off: Clang
# names its switch "experimental-enable-naive-ctu-analysis".
CLANG_CHECKERS = "core,cplusplus,deadcode,nullability,optin,security,unix"
# Checkers that report code quality, portability or platform conventions rather
# than security defects; kept in the raw output only.
CLANG_NON_SECURITY = ("deadcode.", "optin.performance.", "optin.portability.", "optin.osx.", "optin.mpi.", "optin.cplusplus.VirtualCall")
CLANG_RULE_CWES: dict[str, tuple[int, ...]] = {
    "core.DivideZero": (369,),
    "core.NullDereference": (476,),
    "core.uninitialized.ArraySubscript": (457,),
    "core.uninitialized.Assign": (457,),
    "core.uninitialized.Branch": (457,),
    "core.uninitialized.UndefReturn": (457,),
    "nullability.NullableDereferenced": (476,),
    "security.ArrayBound": (119,),
    "security.insecureAPI.gets": (242,),
    "security.insecureAPI.strcpy": (120,),
    "security.insecureAPI.rand": (338,),
    "unix.cstring.NotNullTerminated": (170,),
}


class ClangSAAdapter(ScannerAdapter):
    """The Clang Static Analyzer, one ``clang --analyze`` per translation unit."""

    id = "clang-sa"
    name = "Clang Static Analyzer"
    homepage = "https://clang-analyzer.llvm.org/"
    license = "Apache-2.0 WITH LLVM-exception"
    languages = ("c", "cpp")

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "clang-sa.json"
        argv = [*_driver("clang_sa.py"), "--clang", artifact.executable, "--checkers", CLANG_CHECKERS, "--jobs", str(threads), "--out", str(out)]
        for inc in suite.support_dirs:
            argv += ["--include", inc]
        argv.append(suite.scan_root)
        return Invocation(
            argv=argv,
            env={},
            output_file=str(out),
            output_on_stdout=False,
            config={"args": ["--analyze", f"-analyzer-checker={CLANG_CHECKERS}", "--analyzer-output", "sarif"], "include": "dataset support headers" if suite.support_dirs else None, "threads": threads, "ruleset": "clang-builtin"},
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _load(raw, self.id)
        out = []
        for r in doc["results"]:
            rule = str(r.get("rule", ""))
            cwes = CLANG_RULE_CWES.get(rule, ())
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=rule,
                    path=rel_posix(str(r.get("file", "")), suite.scan_root),
                    line=int(r.get("line") or 0),
                    severity="medium",
                    message=str(r.get("message") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    security=not rule.startswith(CLANG_NON_SECURITY),
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        m = re.search(r"clang version (\S+)", _version_line([artifact.executable, "--version"]))
        return m.group(1) if m else "unknown"
