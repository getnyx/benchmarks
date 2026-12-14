"""AppThreat Atom's C/C++ memory-safety findings."""

from __future__ import annotations

import re
from pathlib import Path

from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact
from .extra import _classes, _cwes, _json, _sev, _version_line


class AtomAdapter(ScannerAdapter):
    id = "atom"
    name = "Atom"
    homepage = "https://github.com/AppThreat/atom"
    license = "MIT"
    languages = ("c", "cpp")

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "atom.json"
        args = [
            "memory-safety", "-l", "c", "--c-frontend", "cdt",
            "--cache", "none", "--no-ast-cache", "--remove-atom", "--format", "json",
        ]
        argv = [artifact.executable, *args, "-o", str(out_dir / "graph.atom"), "-s", str(out)]
        for path in suite.support_dirs:
            argv.extend(["--include-path", path])
        return Invocation(
            argv=[*argv, suite.scan_root],
            env={},
            output_file=str(out),
            output_on_stdout=False,
            config={"args": args, "include_path": "dataset support directories", "ruleset": "atom-builtin"},
        )

    def success_exit_codes(self) -> set[int]:
        return {0}

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        doc = _json(raw, self.id)
        if not isinstance(doc, list):
            raise MalformedOutput("atom output is not a memory-safety findings array")
        findings = []
        root_prefix = Path(suite.scan_root).name + "/"
        text_fields = ("rule", "file", "cwe", "severity", "confidence", "message")
        for result in doc:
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

    def probe_version(self, artifact: ScannerArtifact) -> str:
        match = re.search(r"^atom (\S+)$", _version_line([artifact.executable, "--version"]), re.MULTILINE)
        return match.group(1) if match else "unknown"
