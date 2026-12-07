from .base import MalformedOutput, ScannerAdapter, ScannerArtifact
from .nyx import NyxAdapter
from .semgrep_family import OpenGrepAdapter, SemgrepAdapter

ADAPTERS: dict[str, ScannerAdapter] = {a.id: a for a in (NyxAdapter(), OpenGrepAdapter(), SemgrepAdapter())}

__all__ = ["ADAPTERS", "MalformedOutput", "ScannerAdapter", "ScannerArtifact"]
