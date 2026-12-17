"""Nyx adapter.

Nyx's JSON output carries no CWE ids. Taint findings carry ``evidence.sink_caps``,
the capability bitmask of the sink they reached (``src/labels/types.rs`` in
getnyx/nyx); AST rules encode their class in the rule id. Both are mapped to
canonical classes with the tables below. The tables translate Nyx's own labels;
they are not tuned per dataset, and they are published with every result bundle
so the mapping can be audited.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from ..model import Finding, Suite, rel_posix
from .base import Invocation, MalformedOutput, ScannerAdapter, ScannerArtifact

# Cap bit -> class. Bits that describe sanitizers or sources only (ENV_VAR,
# URL_ENCODE, JSON_PARSE) are absent on purpose.
SINK_CAP_CLASSES: dict[int, str] = {
    1 << 1: "xss",  # HTML_ESCAPE: HTML output sink
    1 << 2: "cmdi",  # SHELL_ESCAPE: shell / process execution
    1 << 5: "path_traversal",  # FILE_IO
    1 << 6: "format_string",  # FMT_STRING
    1 << 7: "sqli",  # SQL_QUERY
    1 << 8: "deserial",  # DESERIALIZE
    1 << 9: "ssrf",  # SSRF
    1 << 10: "codeinj",  # CODE_EXEC
    1 << 11: "weakcipher",  # CRYPTO (tainted cryptographic parameter)
    1 << 12: "auth",  # UNAUTHORIZED_ID
    1 << 13: "data_exfil",  # DATA_EXFIL
    1 << 14: "ldapi",  # LDAP_INJECTION
    1 << 15: "xpathi",  # XPATH_INJECTION
    1 << 16: "header_injection",  # HEADER_INJECTION
    1 << 17: "redirect",  # OPEN_REDIRECT
    1 << 18: "ssti",  # SSTI
    1 << 19: "xxe",  # XXE
    1 << 20: "prototype_pollution",  # PROTOTYPE_POLLUTION
    1 << 21: "trustbound",  # TRUST_BOUNDARY
    1 << 22: "log_injection",  # LOG_INJECTION
    1 << 23: "nosqli",  # NOSQL_QUERY
}

# Specific rule metadata takes precedence over legacy namespaces and tokens.
# An empty tuple means the rule's weakness has no class in this scorer.
EXACT_RULE_CLASSES: dict[str, tuple[str, ...]] = {
    "c.memory.printf_no_fmt": ("format_string",),
    "cpp.memory.printf_no_fmt": ("format_string",),
    "php.crypto.rand": ("weakrand",),
    "js.config.insecure_session_secure": ("securecookie",),
    "ts.config.insecure_session_secure": ("securecookie",),
    "py.xss.jinja_from_string": ("ssti",),
    "js.config.reject_unauthorized": (),
    "ts.config.reject_unauthorized": (),
    "js.crypto.hardcoded_key": (),
    "ts.crypto.hardcoded_key": (),
}

# Rule-id tokens -> class, checked in order against the dotted / dashed id.
RULE_TOKEN_CLASSES: list[tuple[str, str]] = [
    (r"nosql", "nosqli"),
    (r"sql[-_.]?injection|\bsqli\b|\.sql\.", "sqli"),
    (r"cmdi|command|\.exec\.|shell|process", "cmdi"),
    (r"path[-_.]?traversal|\.path\.|file[-_]?access|zip[-_]?slip", "path_traversal"),
    (r"\bxss\b|\.xss\.|html[-_]?injection|innerhtml|document[-_.]write", "xss"),
    (r"ssrf", "ssrf"),
    (r"deser|unserialize|pickle|yaml[-_.]load|marshal", "deserial"),
    (r"code[-_.]?exec|code[-_.]?injection|\beval\b|new_function|\.reflection\.", "codeinj"),
    (r"template[-_.]?injection|ssti", "ssti"),
    (r"open[-_.]?redirect|redirect", "redirect"),
    (r"ldap", "ldapi"),
    (r"xpath", "xpathi"),
    (r"xxe|external[-_.]?entit", "xxe"),
    (r"header[-_.]?injection|response[-_.]?splitting", "header_injection"),
    (r"weak[-_.]?hash|\.md5|\.sha1", "weakhash"),
    (r"weak[-_.]?rand|insecure[-_.]?random|math[-_.]random", "weakrand"),
    (r"weak[-_.]?cipher|\.des\b|\.ecb\b|\.crypto\.", "weakcipher"),
    (r"cookie", "securecookie"),
    (r"trust[-_.]?bound", "trustbound"),
    (r"format[-_.]?string|fmt[-_.]?string", "format_string"),
    (r"prototype", "prototype_pollution"),
    (r"auth|ownership|idor", "auth"),
    (r"exfil", "data_exfil"),
    (r"\.memory\.|buffer|strcpy|sprintf|overflow", "memory_safety"),
    (r"resource[-_.]?leak|double[-_.]?close", "resource"),
]

_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


def classes_for(rule_id: str, sink_caps: int | None) -> tuple[str, ...]:
    out: list[str] = []
    if sink_caps:
        for bit, cls in SINK_CAP_CLASSES.items():
            if sink_caps & bit and cls not in out:
                out.append(cls)
    if not out:
        rid = rule_id.lower()
        # Taint ids are "taint-<class> (source L:C)"; drop the location suffix.
        rid = re.sub(r"\s*\(source[^)]*\)$", "", rid)
        if rid in EXACT_RULE_CLASSES:
            return EXACT_RULE_CLASSES[rid]
        for pattern, cls in RULE_TOKEN_CLASSES:
            if re.search(pattern, rid):
                out.append(cls)
                break
    return tuple(out)


class NyxAdapter(ScannerAdapter):
    id = "nyx"
    name = "Nyx"
    homepage = "https://github.com/getnyx/nyx"
    license = "GPL-3.0-or-later"

    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        out = out_dir / "nyx.json"
        argv = [
            artifact.executable,
            "scan",
            suite.scan_root,
            "--format",
            "json",
            "--quiet",
            "--no-verify",  # static analysis only: no build, no execution
            "--all",  # disable display budgets (LOW caps, rollups) so every finding is emitted
            "--index",
            "off",  # cold scan: never reuse a previous index
            "--engine-profile",
            "deep",  # strongest documented profile: adds backwards taint to the default stack
        ]
        return Invocation(
            argv=argv,
            env={"RAYON_NUM_THREADS": str(threads)},
            output_file=str(out),
            output_on_stdout=True,
            config={
                "args": argv[3:],
                "threads": threads,
                "engine_profile": "deep",
                "notes": "--all turns off Nyx's display budgets, which by default hide LOW findings past 20 and roll up repeats; Semgrep and OpenGrep have no such caps.",
                "ruleset": "built-in",
            },
        )

    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise MalformedOutput(f"nyx output is not JSON: {exc}") from exc
        if isinstance(doc, list):  # older releases emitted a bare array
            items = doc
        elif isinstance(doc, dict) and isinstance(doc.get("findings"), list):
            items = doc["findings"]
        else:
            raise MalformedOutput("nyx output has no findings array")
        findings: list[Finding] = []
        for f in items:
            if not isinstance(f, dict) or "path" not in f:
                raise MalformedOutput("nyx finding without a path")
            rule_id = str(f.get("id") or f.get("rule_id") or "")
            ev = f.get("evidence") or {}
            caps = ev.get("sink_caps") if isinstance(ev, dict) else None
            category = str(f.get("category") or "Security")
            findings.append(
                Finding(
                    scanner=self.id,
                    rule_id=rule_id,
                    path=rel_posix(str(f["path"]), suite.scan_root),
                    line=int(f.get("line") or 0),
                    severity=_SEVERITY.get(str(f.get("severity", "")).lower(), "info"),
                    message=str(f.get("message") or "")[:500],
                    classes=classes_for(rule_id, caps if isinstance(caps, int) else None),
                    security=category.lower() == "security",
                    confidence=f.get("confidence"),
                )
            )
        return findings

    def probe_version(self, artifact: ScannerArtifact) -> str:
        out = subprocess.run([artifact.executable, "--version"], capture_output=True, text=True, timeout=60)
        m = re.search(r"(\d+\.\d+\.\d+\S*)", out.stdout)
        return m.group(1) if m else out.stdout.strip()
