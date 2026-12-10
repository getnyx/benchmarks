"""The scanner adapter interface.

An adapter knows how to obtain one scanner, run it against a directory and turn
its raw output into :class:`~nyxbench.model.Finding` objects. Adapters do not
score anything and never decide what counts as a detection; that is the job of
:mod:`nyxbench.scoring`, so every scanner is judged by the same rules.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import Finding, Suite


class MalformedOutput(Exception):
    """The scanner exited but its output could not be parsed."""


@dataclass
class ScannerArtifact:
    """A concrete, pinned scanner build that the harness can execute."""

    scanner: str
    version: str
    channel: str
    executable: str
    source: str  # where it came from: release URL, PyPI, built from source
    commit: str | None = None
    sha256: str | None = None
    ruleset: dict[str, Any] | None = None  # {id, source, commit, digest, paths}
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Invocation:
    argv: list[str]
    env: dict[str, str]
    output_file: str  # where the scanner's machine-readable output lands
    output_on_stdout: bool  # True: harness redirects stdout to output_file
    config: dict[str, Any]

    def digest(self) -> str:
        """Digest of the settings that affect results (not paths or timing)."""
        blob = json.dumps(self.config, sort_keys=True).encode()
        return "sha256:" + hashlib.sha256(blob).hexdigest()


class ScannerAdapter(ABC):
    id: str
    name: str
    homepage: str
    license: str
    # Languages the scanner analyses; None means it is run on every case. Cases
    # in other languages are scored SKIP for this scanner (METHODOLOGY.md).
    languages: tuple[str, ...] | None = None
    # True when the scanner reads compiled bytecode (``run --bytecode``).
    needs_bytecode: bool = False
    # True when the scanner can use the compiled dataset when one is given
    # (``run --bytecode``) but also runs without it.
    uses_bytecode: bool = False
    # Dataset id -> reason, for datasets the scanner's licence does not allow it
    # to analyse. Such a scanner is not run on the dataset (METHODOLOGY.md).
    excluded_datasets: dict[str, str] = {}

    @abstractmethod
    def invocation(self, artifact: ScannerArtifact, suite: Suite, out_dir: Path, threads: int) -> Invocation:
        """Build the command that scans ``suite.scan_root``."""

    @abstractmethod
    def parse(self, raw: bytes, suite: Suite) -> list[Finding]:
        """Normalize raw output. Raise :class:`MalformedOutput` if unreadable."""

    def success_exit_codes(self) -> set[int]:
        """Exit codes that mean "scan completed", with or without findings."""
        return {0, 1}

    @abstractmethod
    def probe_version(self, artifact: ScannerArtifact) -> str:
        """Run the executable and return the version it reports."""


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def tree_digest(paths: list[Path], root: Path) -> str:
    """Stable digest over the contents of ``paths`` (sorted, root-relative)."""
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.relative_to(root).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return "sha256:" + h.hexdigest()
