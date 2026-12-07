from .base import MalformedOutput, ScannerAdapter, ScannerArtifact
from .extra import BanditAdapter, FindSecBugsAdapter, GosecAdapter, NjsscanAdapter, SighthoundAdapter
from .nyx import NyxAdapter
from .semgrep_family import OpenGrepAdapter, SemgrepAdapter

ADAPTERS: dict[str, ScannerAdapter] = {
    a.id: a
    for a in (
        NyxAdapter(),
        OpenGrepAdapter(),
        SemgrepAdapter(),
        SighthoundAdapter(),
        FindSecBugsAdapter(),
        BanditAdapter(),
        GosecAdapter(),
        NjsscanAdapter(),
    )
}

__all__ = ["ADAPTERS", "MalformedOutput", "ScannerAdapter", "ScannerArtifact"]
