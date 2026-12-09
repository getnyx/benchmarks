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


# ---------------------------------------------------------------- OWASP Python

OWASP_PYTHON = DatasetInfo(
    id="owasp-python",
    title="OWASP Benchmark for Python v0.1",
    upstream="https://github.com/OWASP-Benchmark/BenchmarkPython",
    license="GPL-3.0",
    first_party=False,
    languages=("python",),
    scoring=(
        "Per test case, as for the Java edition: a case is detected when a security finding on its "
        "file names the case's class (via its CWE family); a safe case is a false positive when a "
        "finding on its file names its class. Findings on helpers and the Flask app are not scored."
    ),
    description=(
        "1,230 Python (Flask) test cases across 14 weakness classes from the OWASP Benchmark "
        "project's expectedresults-0.1.csv. Version 0.1 is the project's first Python release."
    ),
)


def load_owasp_python(root: Path) -> list[Suite]:
    csv_path = root / "expectedresults-0.1.csv"
    if not csv_path.is_file():
        raise DatasetError(f"missing {csv_path}")
    # The whole project is scanned (app.py and helpers/ route requests into the
    # test cases); only files under testcode/ are scored.
    suite = Suite("owasp-python", str(root), "python", classes=tuple(sorted(set(C.OWASP_PYTHON_CATEGORIES.values()))))
    with csv_path.open(newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, cat, real, cwe = (x.strip() for x in row[:4])
            if cat not in C.OWASP_PYTHON_CATEGORIES:
                raise DatasetError(f"unknown OWASP category {cat!r} for {name}")
            rel = f"testcode/{name}.py"
            if not (root / rel).is_file():
                raise DatasetError(f"case file missing: {rel}")
            suite.cases.append(
                Case(
                    case_id=name,
                    suite=suite.suite_id,
                    path=rel,
                    language="python",
                    vulnerable=real.lower() == "true",
                    category=C.OWASP_PYTHON_CATEGORIES[cat],
                    cwe=int(cwe),
                    provenance="owasp-benchmark-python",
                )
            )
    if len(suite.cases) != 1230:
        raise DatasetError(f"expected 1230 OWASP Python cases, found {len(suite.cases)}")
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
    "go": ("gin", "gin-legacy", "net_http", "net_http-legacy"),
    "rust": ("actix_web", "actix_web-legacy", "axum", "axum-legacy"),
    "python": ("django", "django-legacy", "django-lts", "fastapi", "fastapi-legacy", "flask", "flask-legacy"),
}
_BP_EXT = {"javascript": ".js", "typescript": ".ts", "go": ".go", "rust": ".rs", "python": ".py"}
# Go, Rust and Python folders carry their module files (go.mod, Cargo.toml with
# lib.rs and shared.rs, requirements.txt) beside testcode/, and scanners that
# resolve modules or follow calls need them, so those suites scan the whole
# framework folder. The JavaScript and TypeScript suites scan testcode/ alone,
# as published.
_BP_WHOLE_FOLDER = {"go", "rust", "python"}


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


def _bp_info(lang_id: str, title: str, langs: tuple[str, ...], frameworks: str, cases: str) -> DatasetInfo:
    return DatasetInfo(
        id=f"benchproctor-{lang_id}",
        title=f"BenchProctor 2026.12.01 ({title})",
        upstream=BENCHPROCTOR.upstream,
        license=BENCHPROCTOR.license,
        first_party=False,
        languages=langs,
        scoring=(
            "Per test case, following BenchProctor's scorer 2.0, as for the JavaScript and TypeScript "
            "set. Each framework folder is its own suite and is scanned whole, with its module files "
            "(go.mod, Cargo.toml and shared code, requirements.txt); only files under testcode/ are scored."
        ),
        description=f"Standalone {title} cases ({frameworks}) from the curated 2026.12.01 release, {cases}, half vulnerable and half safe.",
    )


BENCHPROCTOR_GO = _bp_info("go", "Go", ("go",), "Gin and net/http, current and legacy APIs", "1,200 cases")
BENCHPROCTOR_RUST = _bp_info("rust", "Rust", ("rust",), "Actix Web and Axum, current and legacy APIs", "1,200 cases")
BENCHPROCTOR_PYTHON = _bp_info("python", "Python", ("python",), "Django, FastAPI and Flask, current, legacy and LTS APIs", "2,160 cases")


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
            scan_root = folder if lang in _BP_WHOLE_FOLDER else testcode
            prefix = "testcode/" if lang in _BP_WHOLE_FOLDER else ""
            suite = Suite(f"benchproctor/{lang}/{fw}", str(scan_root), lang)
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
                            path=prefix + _bp_case_file(testcode, name, _BP_EXT[lang]),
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


# ---------------------------------------------------------------- Juliet C/C++

JULIET = DatasetInfo(
    id="juliet-c-cpp",
    title="Juliet Test Suite for C/C++ v1.3",
    upstream="https://samate.nist.gov/SARD/test-suites/112",
    license="Public domain (NIST), CC0-1.0 outside the US",
    first_party=False,
    languages=("c", "cpp"),
    scoring=(
        "Per test case and function. Each Juliet test case has a flawed part (#ifndef OMITBAD) and "
        "fixed variants (#ifndef OMITGOOD), often in the same file. The flawed part is one vulnerable "
        "case and the fixed variants together are one safe case. A case is decided by security "
        "findings inside its own line ranges, so a finding in a fixed function is a false positive "
        "even when the file also holds the flaw. Any security finding counts (as in file mode), because "
        "scanners name memory-safety bugs with different CWEs. The test driver (INCLUDEMAIN) is not scored."
    ),
    description=(
        "NIST's synthetic C and C++ test cases for the weakness classes Nyx and the other scanners "
        "target: command injection, path traversal, format strings, stack and heap buffer overflows, "
        "over-reads, integer overflow, memory leaks, double free, use after free, uninitialized "
        "variables, NULL dereference and weak crypto. Taken from the arichardson/juliet-test-suite-c "
        "mirror of v1.3, because the NIST download is a zip with no stable commit to pin."
    ),
)

_JULIET_CWES = {
    "CWE23_Relative_Path_Traversal": "path_traversal",
    "CWE36_Absolute_Path_Traversal": "path_traversal",
    "CWE78_OS_Command_Injection": "cmdi",
    "CWE121_Stack_Based_Buffer_Overflow": "buffer_overflow",
    "CWE122_Heap_Based_Buffer_Overflow": "heap_buffer_overflow",
    "CWE126_Buffer_Overread": "buffer_overread",
    "CWE134_Uncontrolled_Format_String": "format_string",
    "CWE190_Integer_Overflow": "intoverflow",
    "CWE327_Use_Broken_Crypto": "weakcipher",
    "CWE328_Reversible_One_Way_Hash": "weakhash",
    "CWE338_Weak_PRNG": "weakrand",
    "CWE401_Memory_Leak": "memory_leak",
    "CWE415_Double_Free": "double_free",
    "CWE416_Use_After_Free": "use_after_free",
    "CWE457_Use_of_Uninitialized_Variable": "uninit_variable",
    "CWE476_NULL_Pointer_Dereference": "null_deref",
}
_JULIET_GROUP = re.compile(r"^(?P<key>.+?_\d{2})(?:[a-e]|_bad|_good\w*)?\.(?:c|cpp|h)$")


def _juliet_regions(text: str) -> dict[str, list[tuple[int, int]]]:
    """OMITBAD and OMITGOOD blocks outside the INCLUDEMAIN driver, by kind."""
    out: dict[str, list[tuple[int, int]]] = {"bad": [], "good": []}
    stack: list[tuple[str, int]] = []
    for n, line in enumerate(text.splitlines(), 1):
        t = line.strip()
        if t.startswith("#if"):
            stack.append((t, n))
        elif t.startswith("#endif") and stack:
            opened, start = stack.pop()
            in_main = any("INCLUDEMAIN" in o for o, _ in stack)
            if not in_main and opened.replace(" ", "") in ("#ifndefOMITBAD", "#ifndefOMITGOOD"):
                out["bad" if "OMITBAD" in opened else "good"].append((start, n))
    return out


def load_juliet(root: Path) -> list[Suite]:
    base = root / "testcases"
    if not base.is_dir():
        raise DatasetError(f"missing {base}")
    suites = []
    for folder, cls in _JULIET_CWES.items():
        cwe_dir = base / folder
        if not cwe_dir.is_dir():
            raise DatasetError(f"missing Juliet folder {folder}")
        cwe = int(folder[3:].split("_", 1)[0])
        groups: dict[str, dict[str, list[tuple[str, int, int]]]] = {}
        langs: dict[str, str] = {}
        for f in sorted(cwe_dir.rglob("*")):
            m = _JULIET_GROUP.match(f.name) if f.is_file() else None
            if not m:
                continue
            rel = f.relative_to(cwe_dir).as_posix()
            key = (f.parent.relative_to(cwe_dir) / m.group("key")).as_posix()
            regions = _juliet_regions(f.read_text(errors="replace"))
            g = groups.setdefault(key, {"bad": [], "good": []})
            for kind in ("bad", "good"):
                g[kind] += [(rel, a, b) for a, b in regions[kind]]
            if f.suffix == ".cpp":
                langs[key] = "cpp"
            else:
                langs.setdefault(key, "c")
        suite = Suite(f"juliet/{folder}", str(cwe_dir), None, classes=(cls,), support_dirs=(str(root / "testcasesupport"),))
        for key, g in sorted(groups.items()):
            if not g["bad"] or not g["good"]:
                raise DatasetError(f"Juliet test case {folder}/{key} lacks a bad or good part")
            name = key.rsplit("/", 1)[-1]
            for kind in ("bad", "good"):
                suite.cases.append(
                    Case(
                        case_id=f"{name}/{kind}",
                        suite=suite.suite_id,
                        path=g[kind][0][0],
                        language=langs[key],
                        vulnerable=kind == "bad",
                        category=cls,
                        cwe=cwe,
                        provenance="juliet-1.3",
                        regions=tuple(g[kind]),
                    )
                )
        suites.append(suite)
    return suites


# ---------------------------------------------------------------- Snyk VulnBench

VULNBENCH = DatasetInfo(
    id="snyk-vulnbench",
    title="Snyk VulnBench 2.0 (attacker-reachable)",
    upstream="https://github.com/snyk-labs/snyk-vulnbench",
    license="Apache-2.0; fixture projects keep their upstream licenses",
    first_party=False,
    languages=("go", "python", "typescript", "javascript", "java"),
    scoring=(
        "Recall only. Every case is a real, attacker-reachable source-to-sink flow seeded into a real "
        "application, and the dataset has no safe cases, so precision, F1 and FPR are not reported. "
        "A flow is detected when a security finding that names its class lands within 2 lines of its "
        "sink, the tolerance VulnBench's own scorer uses. VulnBench can also credit a finding at the "
        "source; scanners here report one location per finding, and that location is the sink. "
        "Template injection is scored as code injection (CWE-1336 sits in that family) and IDOR as "
        "missing authorization. Mass-assignment and improper-type-validation flows are left out, "
        "because no CWE family here names them."
    ),
    description=(
        "Real open-source web applications in Go, Python, TypeScript, JavaScript and Java with "
        "seeded, exploitable flows, from the 20 fixtures that carry VulnBench 2.0 attacker-reachable "
        "ground truth. Each fixture is one scan."
    ),
)

_VB_TYPES = {
    "xss": "xss",
    "path-traversal": "path_traversal",
    "command-injection": "cmdi",
    "sql-injection": "sqli",
    "open-redirect": "redirect",
    "ssrf": "ssrf",
    "prototype-pollution": "prototype_pollution",
    "insecure-deserialization": "deserial",
    "template-injection": "codeinj",
    "code-injection": "codeinj",
    "redos": "redos",
    "idor": "auth",
}
_VB_SKIPPED_TYPES = {"mass-assignment", "improper-type-validation"}
_VB_EXT = {
    ".go": "go", ".py": "python", ".ts": "typescript", ".tsx": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".vue": "javascript", ".java": "java",
}
_VB_TOLERANCE = 2


def _jsonc(text: str):
    """Parse VulnBench's JSONC: // and /* */ comments and trailing commas."""
    out, i, in_str = [], 0, False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\":
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            i = text.index("*/", i) + 2
            continue
        else:
            out.append(c)
        i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


def load_vulnbench(root: Path) -> list[Suite]:
    suites = []
    keys = sorted((root / "fixtures").glob("*/findings-attacker-reachable.json"))
    if not keys:
        raise DatasetError("no fixtures/*/findings-attacker-reachable.json")
    for key in keys:
        fixture = key.parent
        project = fixture / "project"
        if not project.is_dir():
            raise DatasetError(f"missing {project}")
        suite = Suite(f"vulnbench/{fixture.name}", str(project), None)
        seen = set()
        for v in _jsonc(key.read_text())["vulnerabilities"]:
            vtype = v["type"]
            if vtype in _VB_SKIPPED_TYPES:
                continue
            if vtype not in _VB_TYPES:
                raise DatasetError(f"{v['id']}: unknown VulnBench type {vtype!r}")
            locs = v["filesRelated"]
            for loc in locs:
                if not (project / loc["file"]).is_file():
                    raise DatasetError(f"{v['id']}: missing {loc['file']}")
            sinks = [l for l in locs if l.get("type") == "sink"] or locs
            sources = [l for l in locs if l.get("type") == "source"] or locs
            lang = next(
                (_VB_EXT[Path(l["file"]).suffix] for l in sources + locs if Path(l["file"]).suffix in _VB_EXT),
                None,
            )
            if lang is None:
                raise DatasetError(f"{v['id']}: no source file in a known language")
            cls = _VB_TYPES[vtype]
            seen.add(cls)
            suite.cases.append(
                Case(
                    case_id=v["id"],
                    suite=suite.suite_id,
                    path=sinks[0]["file"],
                    language=lang,
                    vulnerable=True,
                    category=cls,
                    cwe=C.CLASSES[cls][1],
                    provenance=f"vulnbench:{vtype}",
                    regions=tuple(
                        (l["file"], max(1, int(l["line"]) - _VB_TOLERANCE), int(l["line"]) + _VB_TOLERANCE)
                        for l in sinks
                    ),
                )
            )
        suite.classes = tuple(sorted(seen))
        suites.append(suite)
    return suites


REGISTRY: dict[str, tuple[DatasetInfo, Callable[[Path], list[Suite]], str]] = {
    # id -> (info, loader, scoring mode)
    "owasp-java": (OWASP_JAVA, load_owasp_java, "class"),
    "benchproctor-js-ts": (BENCHPROCTOR, load_benchproctor, "class"),
    "benchproctor-go": (BENCHPROCTOR_GO, lambda r: load_benchproctor(r, ("go",)), "class"),
    "benchproctor-rust": (BENCHPROCTOR_RUST, lambda r: load_benchproctor(r, ("rust",)), "class"),
    "benchproctor-python": (BENCHPROCTOR_PYTHON, lambda r: load_benchproctor(r, ("python",)), "class"),
    "owasp-python": (OWASP_PYTHON, load_owasp_python, "class"),
    "juliet-c-cpp": (JULIET, load_juliet, "file"),
    "snyk-vulnbench": (VULNBENCH, load_vulnbench, "class"),
    "nyx-corpus": (NYX_CORPUS, load_nyx_corpus, "file"),
    "cve-replay": (CVE_REPLAY, load_cve_replay, "file"),
}
