from .atom import AtomAdapter
from .base import MalformedOutput, ScannerAdapter, ScannerArtifact
from .deep import ClangSAAdapter, CodeQLAdapter, JoernAdapter
from .extra import BanditAdapter, CppcheckAdapter, FindSecBugsAdapter, FlawfinderAdapter, GosecAdapter, NjsscanAdapter, SighthoundAdapter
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
        CppcheckAdapter(),
        FlawfinderAdapter(),
        CodeQLAdapter(),
        JoernAdapter(),
        ClangSAAdapter(),
        AtomAdapter(),
    )
}

__all__ = ["ADAPTERS", "MalformedOutput", "ScannerAdapter", "ScannerArtifact"]
