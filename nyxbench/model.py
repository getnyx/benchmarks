"""Plain data types shared by datasets, adapters and scoring."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Any


@dataclass(frozen=True)
class Case:
    """One labelled benchmark case.

    ``path`` is the case's file relative to the suite's scan root, in POSIX form.
    ``category`` is a canonical class id from :mod:`nyxbench.classes`, or ``None``
    for a safe control that carries no class (Nyx's corpus labels those "safe").
    """

    case_id: str
    suite: str
    path: str
    language: str
    vulnerable: bool
    category: str | None
    cwe: int | None = None
    provenance: str | None = None
    notes: str | None = None
    # Line ranges that decide the case, as (path, first line, last line). Empty
    # means the whole of ``path`` decides it. Juliet puts a flawed function and
    # its fixed twins in one file, so its cases are regions, not files.
    regions: tuple[tuple[str, int, int], ...] = ()

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Suite:
    """A directory that is scanned in one scanner invocation, and its cases."""

    suite_id: str
    scan_root: str  # absolute path on the machine running the harness
    language: str | None
    cases: list[Case] = field(default_factory=list)
    # Classes the suite labels; used to tell "scanner does not cover this class"
    # apart from "scanner missed this case".
    classes: tuple[str, ...] = ()
    # Directories outside the scan root that hold headers the suite's code
    # includes (Juliet's testcasesupport/). Only compiler-based scanners read
    # them; they are never scanned or scored.
    support_dirs: tuple[str, ...] = ()


@dataclass
class Finding:
    """A scanner finding normalized to one shape."""

    scanner: str
    rule_id: str
    path: str  # relative to the suite's scan root, POSIX
    line: int
    severity: str  # critical | high | medium | low | info
    message: str = ""
    cwes: tuple[int, ...] = ()
    classes: tuple[str, ...] = ()
    security: bool = True
    confidence: str | None = None

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["cwes"] = list(self.cwes)
        d["classes"] = list(self.classes)
        return d


def rel_posix(path: str, root: str) -> str:
    """Return ``path`` relative to ``root`` as POSIX, tolerating relative input.

    Findings may carry absolute paths, paths relative to the scan root, or
    ``file://`` URIs. A path outside the root stays absolute (or keeps its
    ``..`` segments), so it can never equal a case file's relative path.
    """
    p = path
    if p.startswith("file://"):
        p = p[len("file://"):]
    p = p.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if p.startswith(r + "/"):
        p = p[len(r) + 1:]
    parts = []
    for seg in PurePosixPath(p).parts:
        if seg in ("", "."):
            continue
        if seg == "/":
            parts = ["/"]
            continue
        if seg == "..":
            parts.append("..")
            continue
        parts.append(seg)
    out = "/".join(parts)
    return out[1:] if out.startswith("//") else out
