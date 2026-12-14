"""Adapters for single-purpose open-source scanners.

Each of these covers only some languages, listed in ``languages``. A case in a
language the scanner does not cover is scored ``SKIP``: it is left out of that
scanner's counts rather than read as a miss (METHODOLOGY.md, "Coverage").

Every scanner runs with its built-in rules in the strongest analysis mode it
documents as supported (Cppcheck's exhaustive check level, gosec's audit mode,
SpotBugs at maximum effort), and with anything switched off that would hide
files from it (test-directory or minified-file skipping). Findings are
classified with the CWE ids the scanner itself reports; nothing is tuned per
dataset.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from .. import classes as C
from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact

_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low", "info": "info", "error": "high", "warning": "medium"}


def _sev(v: object) -> str:
    return _SEVERITY.get(str(v or "").strip().lower(), "info")


def _classes(cwes: tuple[int, ...]) -> tuple[str, ...]:
    return tuple(sorted({c for c in (C.class_for_cwe(n) for n in cwes) if c}))


def _cwes(*values: object) -> tuple[int, ...]:
    return tuple(sorted({n for n in (C.parse_cwe(v) for v in values if v not in (None, "")) if n is not None}))


def _json(raw: bytes, scanner: str) -> object:
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise MalformedOutput(f"{scanner} output is not JSON: {exc}") from exc


def _version_line(argv: list[str], env: dict[str, str] | None = None) -> str:
    full = {**os.environ, **(env or {})}
    out = subprocess.run(argv, capture_output=True, text=True, timeout=120, env=full)
    return (out.stdout + "\n" + out.stderr).strip()


class BanditAdapter(ScannerAdapter):
    id = "bandit"
    name = "Bandit"
    homepage = "https://github.com/PyCQA/bandit"
    license = "Apache-2.0"
    languages = ("python",)

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "bandit.json"
        argv = [artifact.executable, "-r", suite.scan_root, "-f", "json", "-o", str(out), "-q"]
        return Invocation(argv=argv, env={}, output_file=str(out), output_on_stdout=False, config={"args": ["-r", "-f", "json", "-q"], "threads": 1, "ruleset": "bandit-builtin"})

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
            raise MalformedOutput("bandit output has no results array")
        out = []
        for r in doc["results"]:
            cwes = _cwes((r.get("issue_cwe") or {}).get("id"))
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=f"{r.get('test_id', '')}:{r.get('test_name', '')}",
                    path=rel_posix(str(r.get("filename", "")), suite.scan_root),
                    line=int(r.get("line_number") or 0),
                    severity=_sev(r.get("issue_severity")),
                    message=str(r.get("issue_text") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    confidence=str(r.get("issue_confidence") or "").lower() or None,
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        line = _version_line([artifact.executable, "--version"])
        first = line.splitlines()[0] if line else ""
        return first.split()[-1] if first.startswith("bandit") else first


class GosecAdapter(ScannerAdapter):
    id = "gosec"
    name = "gosec"
    homepage = "https://github.com/securego/gosec"
    license = "Apache-2.0"
    languages = ("go",)

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "gosec.json"
        # gosec loads packages with the go toolchain; keep its caches out of the
        # staged tree and off the network.
        cache = out_dir / "go"
        env = {"GOCACHE": str(cache / "build"), "GOPATH": str(cache / "path"), "GOFLAGS": "-mod=mod", "GOPROXY": "off", "GOTOOLCHAIN": "local", "GO111MODULE": "auto"}
        # -enable-audit: gosec's audit mode, which turns on its extra checks.
        # -tests: test files are scanned too, like every other staged file.
        argv = [artifact.executable, "-fmt", "json", "-out", str(out), "-quiet", "-no-fail", "-enable-audit", "-tests", f"-concurrency={threads}", "./..."]
        # gosec resolves ./... against its working directory.
        argv = ["sh", "-c", 'cd "$1" && shift && exec "$@"', "gosec", suite.scan_root, *argv]
        return Invocation(argv=argv, env=env, output_file=str(out), output_on_stdout=False, config={"args": ["-fmt", "json", "-quiet", "-no-fail", "-enable-audit", "-tests", "./..."], "threads": threads, "ruleset": "gosec-builtin"})

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, dict) or "Issues" not in doc:
            raise MalformedOutput("gosec output has no Issues")
        out = []
        for r in doc.get("Issues") or []:
            cwes = _cwes((r.get("cwe") or {}).get("id"))
            try:
                line = int(str(r.get("line") or "0").split("-")[0])
            except ValueError:
                line = 0
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(r.get("rule_id", "")),
                    path=rel_posix(str(r.get("file", "")), suite.scan_root),
                    line=line,
                    severity=_sev(r.get("severity")),
                    message=str(r.get("details") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    confidence=str(r.get("confidence") or "").lower() or None,
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        for line in _version_line([artifact.executable, "-version"]).splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
        return "unknown"


class NjsscanAdapter(ScannerAdapter):
    id = "njsscan"
    name = "njsscan"
    homepage = "https://github.com/ajinabraham/njsscan"
    license = "LGPL-3.0-or-later"
    languages = ("javascript", "typescript")
    _semgrep_timeout_seconds = 30

    def _env(self, artifact: ScannerArtifact) -> dict[str, str]:
        # njsscan runs the semgrep it was installed with, from its own venv.
        venv_bin = str(Path(artifact.executable).parent)
        return {
            "PATH": venv_bin + os.pathsep + os.environ.get("PATH", ""),
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "SEMGREP_TIMEOUT": str(self._semgrep_timeout_seconds),
        }

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "njsscan.json"
        config_file = out_dir / "njsscan-config.json"
        extensions = [".cjs", ".jsx", ".mjs", ".ts", ".tsx"]
        config_file.write_text(json.dumps({"nodejs-extensions": extensions}) + "\n", encoding="utf-8")
        argv = [artifact.executable, "--json", "--config", str(config_file), "-o", str(out), suite.scan_root]
        return Invocation(
            argv=argv,
            env=self._env(artifact),
            output_file=str(out),
            output_on_stdout=False,
            config={
                "args": ["--json", "--config"],
                "nodejs-extensions": extensions,
                "threads": 1,
                "ruleset": "njsscan-builtin",
                "semgrep_timeout_seconds": self._semgrep_timeout_seconds,
            },
        )

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, dict) or "nodejs" not in doc:
            raise MalformedOutput("njsscan output has no nodejs results")
        if doc.get("errors"):
            raise MalformedOutput(f"njsscan reported errors: {str(doc['errors'])[:300]}")
        out = []
        for section in ("nodejs", "templates"):
            for rule_id, r in (doc.get(section) or {}).items():
                meta = r.get("metadata") or {}
                cwes = _cwes(meta.get("cwe"))
                for f in r.get("files") or []:
                    lines = f.get("match_lines") or [0]
                    out.append(
                        Finding(
                            scanner=self.id,
                            rule_id=str(rule_id),
                            path=rel_posix(str(f.get("file_path", "")), suite.scan_root),
                            line=int(lines[0] or 0),
                            severity=_sev(meta.get("severity")),
                            message=str(meta.get("description") or "")[:500],
                            cwes=cwes,
                            classes=_classes(cwes),
                        )
                    )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        text = _version_line([artifact.executable, "--version"], self._env(artifact))
        for tok in text.replace("|", " ").split():
            if tok.startswith("v") and tok[1:2].isdigit():
                return tok[1:].strip("\x1b[0m")
        return "unknown"


class SighthoundAdapter(ScannerAdapter):
    id = "sighthound"
    name = "Sighthound"
    homepage = "https://github.com/Corgea/Sighthound"
    license = "MIT"
    languages = ("python", "javascript", "typescript", "java", "go", "csharp", "ruby", "php")

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        # Sighthound skips test directories and minified files by default; the
        # benchmark scans every staged file, so both are switched off.
        argv = [artifact.executable, suite.scan_root, "-o", "json", "--include-test-fixtures", "--skip-minified", "false", "--threads", str(threads)]
        out = out_dir / "sighthound.json"
        return Invocation(argv=argv, env={}, output_file=str(out), output_on_stdout=True, config={"args": ["-o", "json", "--include-test-fixtures", "--skip-minified", "false"], "threads": threads, "ruleset": "sighthound-builtin"})

    def success_exit_codes(self) -> set[int]:
        return {0, 1}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, list):
            raise MalformedOutput("sighthound output is not a list of findings")
        out = []
        for r in doc:
            cwes = _cwes(r.get("cwe_id"))
            path = str(r.get("file", ""))
            if not path.startswith("/"):
                path = os.path.normpath(os.path.join(suite.scan_root, path))
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(r.get("finding_type") or r.get("cwe_id") or ""),
                    path=rel_posix(path, suite.scan_root),
                    line=int(r.get("line") or 0),
                    severity=_sev(r.get("severity")),
                    message=str(r.get("description") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    confidence=str(r.get("confidence") or "").lower() or None,
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        first = _version_line([artifact.executable, "--version"]).splitlines()[0]
        return first.split()[-1]


class FindSecBugsAdapter(ScannerAdapter):
    """SpotBugs with the Find Security Bugs plugin.

    SpotBugs analyses compiled bytecode, so it needs the dataset built first
    (``--bytecode DIR`` with ``classes/`` and ``classpath.txt``; see
    scripts/build-java-bytecode.sh). Build time is not part of the scan time.
    Findings in category SECURITY are scored; the rest of SpotBugs' checks
    (correctness, style, performance) are kept in the raw output only.
    """

    id = "findsecbugs"
    name = "SpotBugs + Find Security Bugs"
    homepage = "https://find-sec-bugs.github.io/"
    license = "LGPL-2.1 (SpotBugs), LGPL-3.0 (Find Security Bugs)"
    languages = ("java",)
    needs_bytecode = True

    @staticmethod
    def _source_root(suite: Suite) -> Path:
        root = Path(suite.scan_root)
        maven_sources = root / "src" / "main" / "java"
        return maven_sources if maven_sources.is_dir() else root

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        bc = artifact.extra.get("bytecode")
        plugin = artifact.extra.get("plugin")
        if not bc or not plugin:
            raise ValueError("findsecbugs needs --bytecode and the Find Security Bugs plugin")
        classes_dir = Path(bc) / "classes"
        cp = (Path(bc) / "classpath.txt").read_text().strip()
        out = out_dir / "findsecbugs.xml"
        argv = [
            artifact.executable, "-textui", "-quiet", "-effort:max", "-low",
            "-pluginList", plugin,
            "-auxclasspath", cp,
            "-sourcepath", str(self._source_root(suite)),
            f"-xml:withMessages={out}",
            str(classes_dir),
        ]
        return Invocation(
            argv=argv,
            env={},
            output_file=str(out),
            output_on_stdout=False,
            config={"args": ["-textui", "-effort:max", "-low", "-xml:withMessages"], "threads": 1, "ruleset": "findsecbugs-plugin", "plugin_sha256": artifact.extra.get("plugin_sha256")},
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise MalformedOutput(f"findsecbugs output is not XML: {exc}") from exc
        if root.tag != "BugCollection":
            raise MalformedOutput("findsecbugs output is not a SpotBugs BugCollection")
        scan_root = Path(suite.scan_root)
        source_prefix = self._source_root(suite).relative_to(scan_root)
        out = []
        for b in root.iter("BugInstance"):
            line = None
            for sl in b.findall("SourceLine"):
                if sl.get("primary") == "true" or line is None:
                    line = sl
            if line is None:
                cls = b.find("Class")
                line = cls.find("SourceLine") if cls is not None else None
            if line is None or not line.get("sourcepath"):
                continue
            path = rel_posix(line.get("sourcepath", ""), suite.scan_root)
            source_path = source_prefix / path
            if source_prefix.parts and (scan_root / source_path).is_file():
                path = source_path.as_posix()
            cwes = _cwes(b.get("cweid"))
            prio = {"1": "high", "2": "medium", "3": "low"}.get(b.get("priority", ""), "info")
            msg = b.findtext("ShortMessage") or ""
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(b.get("type", "")),
                    path=path,
                    line=int(line.get("start") or 0),
                    severity=prio,
                    message=msg[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    security=b.get("category") == "SECURITY",
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        # The JVM may print notes (JAVA_TOOL_OPTIONS) around the version line.
        for line in _version_line([artifact.executable, "-textui", "-version"]).splitlines():
            if re.fullmatch(r"\d+(\.\d+)+\S*", line.strip()):
                return line.strip()
        return "unknown"


class CppcheckAdapter(ScannerAdapter):
    """Cppcheck with its default checks plus ``warning``.

    Cppcheck has no security category, so findings of severity ``error`` and
    ``warning`` count as security findings (memory safety, undefined behaviour,
    buffer and pointer misuse); ``style``, ``performance``, ``portability`` and
    ``information`` stay in the raw output.
    """

    id = "cppcheck"
    name = "Cppcheck"
    homepage = "https://cppcheck.sourceforge.io/"
    license = "GPL-3.0"
    languages = ("c", "cpp")
    _SECURITY = {"error", "warning"}

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "cppcheck.xml"
        # --max-configs=1: one preprocessor configuration per file. Juliet's
        # OMITBAD/OMITGOOD guards are then all off, so both parts are checked.
        # --check-level=exhaustive: Cppcheck's deepest value-flow analysis
        # (the default "normal" level limits it for speed).
        args = ["--enable=warning", "--check-level=exhaustive", "--xml", "--xml-version=2", "--quiet", "--max-configs=1"]
        argv = [artifact.executable, *args, f"-j{threads}", f"--output-file={out}", suite.scan_root]
        return Invocation(argv=argv, env={}, output_file=str(out), output_on_stdout=False, config={"args": args, "threads": threads, "ruleset": "cppcheck-builtin"})

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise MalformedOutput(f"cppcheck output is not XML: {exc}") from exc
        if root.tag != "results" or root.find("errors") is None:
            raise MalformedOutput("cppcheck output has no <errors>")
        out = []
        for e in root.iter("error"):
            loc = e.find("location")
            if loc is None or not loc.get("file"):
                continue
            sev = e.get("severity", "")
            cwes = _cwes(e.get("cwe"))
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(e.get("id", "")),
                    path=rel_posix(str(loc.get("file")), suite.scan_root),
                    line=int(loc.get("line") or 0),
                    severity={"error": "high", "warning": "medium"}.get(sev, "info"),
                    message=str(e.get("msg") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    security=sev in self._SECURITY,
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        line = _version_line([artifact.executable, "--version"])
        return line.split()[-1] if line.startswith("Cppcheck") else line


class FlawfinderAdapter(ScannerAdapter):
    """Flawfinder: a lexical scanner for risky C and C++ calls.

    Every hit is a security finding at its default minimum level (1).
    """

    id = "flawfinder"
    name = "Flawfinder"
    homepage = "https://dwheeler.com/flawfinder/"
    license = "GPL-2.0-or-later"
    languages = ("c", "cpp")

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "flawfinder.csv"
        args = ["--csv", "--dataonly", "--quiet"]
        argv = [artifact.executable, *args, suite.scan_root]
        return Invocation(argv=argv, env={}, output_file=str(out), output_on_stdout=True, config={"args": args, "threads": 1, "ruleset": "flawfinder-builtin"})

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        import csv
        import io

        text = raw.decode("utf-8", errors="replace")
        rows = list(csv.DictReader(io.StringIO(text)))
        if text.strip() and (not rows or "File" not in rows[0] or "Line" not in rows[0]):
            raise MalformedOutput("flawfinder output is not its CSV format")
        out = []
        for r in rows:
            cwes = _cwes(*re.findall(r"CWE-\d+", r.get("CWEs") or ""))
            lvl = int(r.get("Level") or 0)
            out.append(
                Finding(
                    scanner=self.id,
                    rule_id=str(r.get("RuleId") or r.get("Name") or ""),
                    path=rel_posix(str(r.get("File", "")), suite.scan_root),
                    line=int(r.get("Line") or 0),
                    severity="high" if lvl >= 4 else "medium" if lvl >= 2 else "low",
                    message=str(r.get("Warning") or "")[:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                )
            )
        return out

    def probe_version(self, artifact: ScannerArtifact) -> str:
        return _version_line([artifact.executable, "--version"]).splitlines()[0].strip()
