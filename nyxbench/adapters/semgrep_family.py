"""Adapters for Semgrep Community Edition and OpenGrep.

Both read the same rule format and write the same JSON, so they share one
implementation. Each runs with its own upstream rule repository at a pinned
commit: semgrep/semgrep-rules for Semgrep CE and opengrep/opengrep-rules for
OpenGrep. C and C++ suites also load the pinned C/C++ pack from
0xdea/semgrep-rules. Rules are selected by language directory.

Findings are classified with the CWE ids the rules declare in
``metadata.cwe``. A finding whose rule says ``metadata.category`` is not
``security`` (for example ``correctness`` or ``best-practice``) is kept in the
raw output but is not scored.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from .. import classes as C
from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact

# Suite language -> native rule directories. C++ uses the supplemental pack.
RULE_DIRS = {
    "python": ("python",),
    "javascript": ("javascript",),
    "typescript": ("javascript", "typescript"),
    "go": ("go",),
    "java": ("java",),
    "php": ("php",),
    "ruby": ("ruby",),
    "rust": ("rust",),
    "c": ("c",),
    "cpp": (),
}
C_RULESET = "0xdea-c-cpp"

_SEVERITY = {"error": "high", "warning": "medium", "info": "low", "critical": "critical", "high": "high", "medium": "medium", "low": "low"}


_LANG_DIRS = {d for dirs in RULE_DIRS.values() for d in dirs}


def short_rule_id(check_id: str) -> str:
    """Drop the local checkout path Semgrep prefixes to ids of rules loaded from disk.

    ``home.user.rules.semgrep-rules.java.lang.security.x`` -> ``java.lang.security.x``
    """
    parts = check_id.split(".")
    for i, seg in enumerate(parts[:-1]):
        if seg in _LANG_DIRS and i + 1 < len(parts) and parts[i + 1] not in _LANG_DIRS:
            return ".".join(parts[i:])
    return check_id


def rule_paths(ruleset_root: str, language: str | None) -> list[str]:
    langs = (language,) if language else RULE_DIRS
    dirs: list[str] = []
    for lang in langs:
        for d in RULE_DIRS.get(lang, ()):
            p = Path(ruleset_root) / d
            if p.is_dir() and str(p) not in dirs:
                dirs.append(str(p))
    return dirs


class _SemgrepFamily(ScannerAdapter):
    binary_args: list[str] = []
    languages = tuple(RULE_DIRS)

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        if not artifact.ruleset or not artifact.ruleset.get("path"):
            raise ValueError(f"{self.id}: artifact has no ruleset path")
        out = out_dir / f"{self.id}.json"
        rules = rule_paths(artifact.ruleset["path"], suite.language)
        rel_rules = [Path(path).name for path in rules]
        suite_languages = {suite.language} if suite.language else {case.language for case in suite.cases}
        supplemental = None
        if suite_languages & {"c", "cpp"}:
            cpp_rules = artifact.extra.get("extras", {}).get(C_RULESET)
            supplemental = artifact.ruleset.get("supplemental", {}).get(C_RULESET)
            if not cpp_rules or not Path(cpp_rules).is_dir() or not supplemental:
                raise ValueError(f"{self.id}: artifact has no pinned {C_RULESET} ruleset")
            rules.append(cpp_rules)
            rel_rules.append(f"{C_RULESET}/rules/c")
        if not rules:
            raise ValueError(f"{self.id}: no rule directories for language {suite.language!r}")
        argv = [
            artifact.executable,
            *self.binary_args,
            "--json",
            "--output",
            str(out),
            "--jobs",
            str(threads),
            "--timeout",
            "30",
            "--no-git-ignore",
        ]
        argv += self.extra_flags()
        for r in rules:
            argv += ["--config", r]
        argv.append(suite.scan_root)
        return Invocation(
            argv=argv,
            env={},
            output_file=str(out),
            output_on_stdout=False,
            config={
                "args": [a for a in argv[1:] if a not in rules and a != suite.scan_root and a != str(out)],
                "threads": threads,
                "ruleset": artifact.ruleset.get("id"),
                "ruleset_commit": artifact.ruleset.get("commit"),
                "rule_dirs": rel_rules,
                **({"supplemental_ruleset": supplemental} if supplemental else {}),
            },
        )

    def extra_flags(self) -> list[str]:
        return ["--metrics=off", "--disable-version-check"]

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise MalformedOutput(f"{self.id} output is not JSON: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
            raise MalformedOutput(f"{self.id} output has no results array")
        out: list[Finding] = []
        for r in doc["results"]:
            extra = r.get("extra") or {}
            meta = extra.get("metadata") or {}
            cwes_raw = meta.get("cwe") or []
            if isinstance(cwes_raw, str):
                cwes_raw = [cwes_raw]
            cwes = tuple(sorted({n for n in (C.parse_cwe(x) for x in cwes_raw) if n is not None}))
            classes = tuple(sorted({c for c in (C.class_for_cwe(n) for n in cwes) if c}))
            category = str(meta.get("category") or "").lower()
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=short_rule_id(str(r.get("check_id", ""))),
                    path=rel_posix(str(r.get("path", "")), suite.scan_root),
                    line=int((r.get("start") or {}).get("line") or 0),
                    severity=_SEVERITY.get(str(extra.get("severity", "")).lower(), "info"),
                    message=str(extra.get("message") or "")[:500],
                    cwes=cwes,
                    classes=classes,
                    security=category == "security",
                    confidence=(str(meta.get("confidence")).title() if meta.get("confidence") else None),
                )
            )
        return out

    def scan_errors(self, raw: bytes) -> list[dict]:
        try:
            doc = json.loads(raw)
        except ValueError:
            return []
        errs = doc.get("errors") if isinstance(doc, dict) else None
        return errs if isinstance(errs, list) else []

    def probe_version(self, artifact: ScannerArtifact) -> str:
        out = subprocess.run([artifact.executable, "--version"], capture_output=True, text=True, timeout=120)
        m = re.search(r"(\d+\.\d+\.\d+\S*)", out.stdout + out.stderr)
        return m.group(1) if m else out.stdout.strip()


class SemgrepAdapter(_SemgrepFamily):
    id = "semgrep"
    name = "Semgrep CE"
    homepage = "https://github.com/semgrep/semgrep"
    license = "LGPL-2.1"
    binary_args = ["scan"]


class OpenGrepAdapter(_SemgrepFamily):
    id = "opengrep"
    name = "OpenGrep"
    homepage = "https://github.com/opengrep/opengrep"
    license = "LGPL-2.1"
    binary_args = ["scan"]

    def extra_flags(self) -> list[str]:
        # OpenGrep has no telemetry and no version check to switch off. Its
        # strongest supported analysis is on: intra-file inter-procedural taint
        # for every taint rule, and cross-file taint for the rules marked
        # ``interfile: true``, with no limit on the cross-file call depth
        # (METHODOLOGY.md, "Configuration").
        return ["--taint-intrafile", "--enable-interfile", "--interfile-depth=-1"]
