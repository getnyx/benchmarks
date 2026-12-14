"""AppThreat Atom's native security-tagged flows and memory-safety findings."""

from __future__ import annotations

import os
import re
from pathlib import Path

from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact
from .deep import _driver
from .extra import _classes, _cwes, _json, _sev, _version_line


# Atom uses one frontend for both C/C++ and one for both JavaScript/TypeScript.
FRONTENDS = {
    "c": "c", "cpp": "c", "java": "java", "javascript": "js", "typescript": "js",
    "php": "php", "python": "python", "ruby": "ruby",
}

# Specific upstream sink tags that identify a weakness class. Non-security
# reachability tags such as framework-output and file-io are inventory data.
SINKS = {
    "sql": (89, ("sqli",)),
    "shell-exec": (78, ("cmdi",)),
    "command-injection": (78, ("cmdi",)),
    "ssrf": (918, ("ssrf",)),
    "path-traversal": (22, ("path_traversal",)),
    "template-injection": (1336, ("codeinj", "ssti")),
    "ldap": (90, ("ldapi",)),
    "xxe": (611, ("xxe",)),
    "unsafe-deserialization": (502, ("deserial",)),
    "xss": (79, ("xss",)),
}

# Atom's general execution tag spans several weakness classes. Only qualify
# it where the reported method identifies an OS command or source evaluator.
EXECUTION_CLASSES = {
    "java.lang.Runtime.exec": (78, ("cmdi",)),
    "java.lang.ProcessBuilder.start": (78, ("cmdi",)),
    "javax.script.ScriptEngine.eval": (94, ("codeinj",)),
    "__builtin.eval": (94, ("codeinj",)),
    "__builtin.exec": (94, ("codeinj",)),
    "eval": (94, ("codeinj",)),
}


class AtomAdapter(ScannerAdapter):
    id = "atom"
    name = "Atom"
    homepage = "https://github.com/AppThreat/atom"
    license = "MIT"
    languages = tuple(FRONTENDS)
    uses_bytecode = True  # Uses the independently prepared Java dependency jars when available.

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "atom.json"
        languages = sorted({FRONTENDS[c.language] for c in suite.cases if c.language in FRONTENDS})
        argv = [*_driver("atom_scan.py"), "--atom", artifact.executable, "--out", str(out)]
        for language in languages:
            argv.extend(["--language", language])
        extras = artifact.extra.get("extras", {})
        extra_sha = artifact.extra.get("extras_sha256", {})
        edga = extras.get("edga")
        java_atom = extras.get("atom-jvm")
        c_frontend = "edg-fallback" if edga else "cdt"
        if edga:
            argv.extend(["--edga", edga])
        if java_atom:
            argv.extend(["--java-atom", java_atom])
        for path in suite.support_dirs:
            argv.extend(["--include", path])
        bytecode = artifact.extra.get("bytecode")
        if bytecode and "java" in languages:
            jars = (Path(bytecode) / "classpath.txt").read_text().strip().split(":")
            argv.extend(["--java-jars", ",".join(path for path in jars if path.endswith(".jar"))])
        parsetools = os.environ.get("NYXBENCH_ATOM_PARSETOOLS_BIN")
        env = {"PATH": os.pathsep.join((str(Path(parsetools).resolve()), os.environ.get("PATH", os.defpath)))} if parsetools else {}
        return Invocation(
            argv=[*argv, suite.scan_root],
            env=env,
            output_file=str(out),
            output_on_stdout=False,
            config={
                "reachables": "default sources and sinks, plus the built-in xss tag on JS/TS",
                "memory_safety": "C/C++ on the graph built by reachables",
                "c_frontend": c_frontend,
                "edga_sha256": extra_sha.get("edga"),
                "java_runtime": "JVM distribution" if java_atom else "primary distribution",
                "atom_jvm_sha256": extra_sha.get("atom-jvm"),
                "parsetools_lock_sha256": os.environ.get("NYXBENCH_ATOM_PARSETOOLS_LOCK_SHA256"),
                "cache": "none",
                "project_build_tools": False,
                "include_path": "dataset support directories",
                "ruleset": "atom-builtin",
            },
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, dict) or not all(isinstance(doc.get(key), list) for key in ("memory_safety", "reachables")):
            raise MalformedOutput("atom output has no memory-safety or reachables array")
        self._check_parsing(doc.get("parse_reports", {}), suite)
        return self._parse_memory(doc["memory_safety"], suite) + self._parse_reachables(doc["reachables"], suite)

    def _check_parsing(self, reports: dict, suite: Suite) -> None:
        for frontend, report in reports.items():
            expected = {c.path for c in suite.cases if FRONTENDS.get(c.language) == frontend}
            dropped = {
                rel_posix(r["file"], suite.scan_root)
                for r in report.get("records", [])
                if r.get("outcome") in {"unparsed", "dropped"} and r.get("file")
            }
            if expected and expected <= dropped:
                raise MalformedOutput(f"atom {frontend} frontend dropped all {len(expected)} labelled files")

    def _parse_memory(self, results: list, suite: Suite) -> list[Finding]:
        findings = []
        root_prefix = Path(suite.scan_root).name + "/"
        text_fields = ("rule", "file", "cwe", "severity", "confidence", "message")
        for result in results:
            if not isinstance(result, dict) or any(not isinstance(result.get(field), str) for field in text_fields):
                raise MalformedOutput("atom finding has missing or invalid text fields")
            line = result.get("line")
            if type(line) is not int or line < 0:
                raise MalformedOutput("atom finding has an invalid line number")
            # Atom prefixes files inside the scanned tree with the input directory's name.
            path = result["file"].removeprefix(root_prefix)
            cwes = _cwes(result["cwe"])
            findings.append(
                Finding(
                    scanner=self.id,
                    rule_id=result["rule"],
                    path=rel_posix(path, suite.scan_root),
                    line=line,
                    severity=_sev(result["severity"]),
                    message=result["message"][:500],
                    cwes=cwes,
                    classes=_classes(cwes),
                    confidence=result["confidence"],
                )
            )
        return findings

    def _parse_reachables(self, results: list, suite: Suite) -> list[Finding]:
        findings = {}
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("flows"), list):
                raise MalformedOutput("atom reachability entry has no flow array")
            flow = result["flows"]
            if not flow:
                continue
            sink = flow[-1]
            if not isinstance(sink, dict) or not isinstance(sink.get("tags", ""), str):
                raise MalformedOutput("atom reachability sink has invalid tags")
            tags = {tag.strip() for tag in sink.get("tags", "").split(",")}
            labels = tags & SINKS.keys()
            if not labels and "code-execution" in tags:
                # Upstream applies this tag to shell commands, script evaluators,
                # dynamic includes and other different kinds of execution.
                labels = {"code-execution"}
            file = sink.get("parentFileName") or sink.get("fileName")
            if not file or not labels:
                continue
            line = sink.get("lineNumber") or 0
            if not isinstance(file, str) or type(line) is not int or line < 0:
                raise MalformedOutput("atom reachability sink has an invalid location")
            path = rel_posix(file, suite.scan_root)
            for label in sorted(labels):
                cwe, classes = SINKS.get(label, (None, ()))
                if label == "code-execution":
                    method = str(sink.get("fullName") or "").partition(":")[0]
                    cwe, classes = EXECUTION_CLASSES.get(method, (None, ()))
                rule = f"atom:reachables:{label}"
                findings[path, line, rule, classes] = Finding(
                    scanner=self.id, rule_id=rule, path=path, line=line,
                    severity="high", message=f"Reachable sink tagged {label}",
                    cwes=(cwe,) if cwe is not None else (), classes=classes,
                )
        return [findings[key] for key in sorted(findings)]

    def probe_version(self, artifact: ScannerArtifact) -> str:
        match = re.search(r"^atom (\S+)$", _version_line([artifact.executable, "--version"]), re.MULTILINE)
        return match.group(1) if match else "unknown"
