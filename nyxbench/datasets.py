"""Dataset loaders.

Each loader turns a checked-out dataset into suites: directories that are scanned
in one scanner invocation, with their labelled cases. Loaders never guess: a
case whose file is missing, or a label the harness does not understand, is a
hard error, because silently dropping cases changes every metric.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import classes as C
from .model import Case, Suite


class DatasetError(Exception):
    pass


@dataclass(frozen=True)
class DatasetInfo:
    id: str
    title: str
    upstream: str
    license: str
    first_party: bool
    languages: tuple[str, ...]
    scoring: str
    description: str


# ---------------------------------------------------------------- OWASP Java

OWASP_JAVA = DatasetInfo(
    id="owasp-java",
    title="OWASP Benchmark for Java v1.2",
    upstream="https://github.com/OWASP-Benchmark/BenchmarkJava",
    license="GPL-2.0",
    first_party=False,
    languages=("java",),
    scoring=(
        "Per test case. A case is detected when a security finding on its file names the case's "
        "class (via its CWE family). A safe case is a false positive when a finding on its file "
        "names the case's class. Findings on helper files outside testcode/ are not scored."
    ),
    description=(
        "2,740 Java servlet test cases across 11 weakness classes, 1,415 vulnerable and 1,325 safe, "
        "from the OWASP Benchmark project's expectedresults-1.2.csv."
    ),
)


def load_owasp_java(root: Path) -> list[Suite]:
    csv_path = root / "expectedresults-1.2.csv"
    scan_root = root / "src" / "main" / "java"
    testcode = "org/owasp/benchmark/testcode"
    if not csv_path.is_file():
        raise DatasetError(f"missing {csv_path}")
    suite = Suite("owasp-java", str(scan_root), "java", classes=tuple(sorted(set(C.OWASP_JAVA_CATEGORIES.values()))))
    with csv_path.open(newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, cat, real, cwe = (x.strip() for x in row[:4])
            if cat not in C.OWASP_JAVA_CATEGORIES:
                raise DatasetError(f"unknown OWASP category {cat!r} for {name}")
            rel = f"{testcode}/{name}.java"
            if not (scan_root / rel).is_file():
                raise DatasetError(f"case file missing: {rel}")
            suite.cases.append(
                Case(
                    case_id=name,
                    suite=suite.suite_id,
                    path=rel,
                    language="java",
                    vulnerable=real.lower() == "true",
                    category=C.OWASP_JAVA_CATEGORIES[cat],
                    cwe=int(cwe),
                    provenance="owasp-benchmark",
                )
            )
    if len(suite.cases) != 2740:
        raise DatasetError(f"expected 2740 OWASP cases, found {len(suite.cases)}")
    return [suite]


# ---------------------------------------------------------------- BenchProctor

BENCHPROCTOR = DatasetInfo(
    id="benchproctor-js-ts",
    title="BenchProctor 2026.12.01 (JavaScript and TypeScript)",
    upstream="https://github.com/TheAuditorTool/BenchProctor",
    license="Apache-2.0",
    first_party=False,
    languages=("javascript", "typescript"),
    scoring=(
        "Per test case, following BenchProctor's scorer 2.0: a case is detected when a finding on its "
        "file names a CWE in the case's CWE family. Scanners that do not emit CWEs are mapped through "
        "a published rule-to-class table instead. Each framework folder is a separate suite and is "
        "scanned on its own because test names restart in every folder."
    ),
    description=(
        "Standalone JavaScript (Express 4/5, Koa 2/3) and TypeScript (Express, NestJS) cases from the "
        "curated 2026.12.01 release, half vulnerable and half safe."
    ),
)

_BP_SUITES = {
    "javascript": ("express", "express-legacy", "koa", "koa-legacy"),
    "typescript": ("express_ts", "express_ts-legacy", "nestjs", "nestjs-legacy"),
}
_BP_EXT = {"javascript": ".js", "typescript": ".ts"}


def _bp_case_file(testcode: Path, name: str, ext: str) -> str:
    m = re.fullmatch(r"BenchmarkTest(\d+)", name)
    if not m:
        raise DatasetError(f"unexpected BenchProctor test name {name!r}")
    stem = f"benchmark_test_{m.group(1)}"
    direct = testcode / f"{stem}{ext}"
    if direct.is_file():
        return direct.relative_to(testcode).as_posix()
    hits = sorted(p for p in testcode.rglob(f"{stem}*{ext}") if p.is_file())
    if len(hits) == 1:
        return hits[0].relative_to(testcode).as_posix()
    raise DatasetError(f"cannot resolve case file for {name} under {testcode} ({len(hits)} candidates)")


def load_benchproctor(root: Path, languages: tuple[str, ...] = ("javascript", "typescript")) -> list[Suite]:
    base = root / "Benchmarks" / "standalone"
    suites: list[Suite] = []
    for lang in languages:
        for fw in _BP_SUITES[lang]:
            folder = base / lang / fw
            csvs = sorted(folder.glob("expectedresults-*.csv"))
            if len(csvs) != 1:
                raise DatasetError(f"expected one answer key in {folder}, found {len(csvs)}")
            testcode = folder / "testcode"
            suite = Suite(f"benchproctor/{lang}/{fw}", str(testcode), lang)
            seen: set[str] = set()
            with csvs[0].open(newline="") as fh:
                for row in csv.reader(fh):
                    if not row or row[0].startswith("#"):
                        continue
                    name, cat, real, cwe = (x.strip() for x in row[:4])
                    cls = C.BENCHPROCTOR_CATEGORIES.get(cat) or C.class_for_cwe(cwe)
                    if cls is None:
                        raise DatasetError(f"unknown BenchProctor category {cat!r} (CWE {cwe})")
                    seen.add(cls)
                    suite.cases.append(
                        Case(
                            case_id=f"{fw}/{name}",
                            suite=suite.suite_id,
                            path=_bp_case_file(testcode, name, _BP_EXT[lang]),
                            language=lang,
                            vulnerable=real.lower() == "true",
                            category=cls,
                            cwe=int(cwe),
                            provenance="benchproctor-2026.12.01",
                            notes=row[4].strip() if len(row) > 4 else None,
                        )
                    )
            suite.classes = tuple(sorted(seen))
            suites.append(suite)
    return suites


# ---------------------------------------------------------------- Nyx corpus

NYX_CORPUS = DatasetInfo(
    id="nyx-corpus",
    title="Nyx first-party corpus",
    upstream="https://github.com/getnyx/nyx/tree/master/tests/benchmark",
    license="GPL-3.0-or-later",
    first_party=True,
    languages=("python", "javascript", "typescript", "go", "java", "php", "ruby", "rust", "c", "cpp"),
    scoring=(
        "File-level presence, as in Nyx's own Mode 1: a vulnerable case is detected when any security "
        "finding lands on its file; a safe control is a false positive when any security finding lands "
        "on it. The corpus labels safe controls without a class, so a class-aware false-positive rule "
        "is not defined here. Disabled cases are excluded."
    ),
    description=(
        "Written by the Nyx maintainers to exercise Nyx's detectors: mostly 8 to 20 line synthetic "
        "fixtures, one vulnerability or one safe pattern per file. Nyx is tuned against this corpus, "
        "so its scores here are a regression signal, not a fair comparison."
    ),
)

CVE_REPLAY = DatasetInfo(
    id="cve-replay",
    title="CVE replay pairs (first-party reductions)",
    upstream="https://github.com/getnyx/nyx/tree/master/tests/benchmark/cve_corpus",
    license="per-advisory upstream licenses, see RESULTS.md in getnyx/nyx",
    first_party=True,
    languages=("python", "javascript", "typescript", "go", "java", "php", "ruby", "rust", "c", "cpp"),
    scoring=(
        "Each published advisory is reduced to a vulnerable file and its patched counterpart. The "
        "vulnerable file is detected when any security finding lands on it; the patched file is a "
        "false positive when any security finding lands on it."
    ),
    description=(
        "Minimal reproducers of published CVEs and GHSAs, reduced by the Nyx maintainers, each with a "
        "vulnerable and a patched variant. First-party: reductions were written alongside Nyx's rules."
    ),
)


def _load_nyx_ground_truth(root: Path, want_cve: bool) -> list[Suite]:
    bench = root / "tests" / "benchmark"
    gt = json.loads((bench / "ground_truth.json").read_text())
    scan_root = bench / ("cve_corpus" if want_cve else "corpus")
    suite = Suite("cve-replay" if want_cve else "nyx-corpus", str(scan_root), None)
    seen = set()
    for c in gt["cases"]:
        if c.get("disabled"):
            continue
        is_cve = c.get("provenance") == "real_cve"
        if is_cve != want_cve:
            continue
        rel = c["file"].removeprefix("cve_corpus/")
        if not (scan_root / rel).exists():
            raise DatasetError(f"case file missing: {rel}")
        raw_cls = c.get("vuln_class")
        cls = None if raw_cls == "safe" else C.NYX_CORPUS_CLASSES.get(raw_cls, raw_cls)
        if cls:
            seen.add(cls)
        suite.cases.append(
            Case(
                case_id=c["case_id"],
                suite=suite.suite_id,
                path=rel,
                language=c["language"],
                vulnerable=bool(c["is_vulnerable"]),
                category=cls,
                cwe=C.parse_cwe(c.get("cwe")),
                provenance=c.get("provenance"),
            )
        )
    suite.classes = tuple(sorted(seen))
    return [suite]


def load_nyx_corpus(root: Path) -> list[Suite]:
    return _load_nyx_ground_truth(root, want_cve=False)


def load_cve_replay(root: Path) -> list[Suite]:
    return _load_nyx_ground_truth(root, want_cve=True)


REGISTRY: dict[str, tuple[DatasetInfo, Callable[[Path], list[Suite]], str]] = {
    # id -> (info, loader, scoring mode)
    "owasp-java": (OWASP_JAVA, load_owasp_java, "class"),
    "benchproctor-js-ts": (BENCHPROCTOR, load_benchproctor, "class"),
    "nyx-corpus": (NYX_CORPUS, load_nyx_corpus, "file"),
    "cve-replay": (CVE_REPLAY, load_cve_replay, "file"),
}
