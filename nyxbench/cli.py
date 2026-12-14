"""Command line entry point: ``python -m nyxbench <command>``."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from . import BUNDLE_SCHEMA_VERSION, HARNESS_VERSION
from .adapters import ADAPTERS, MalformedOutput
from .artifacts import ArtifactError, attach_ruleset, git_head, load_manifest, obtain
from .datasets import REGISTRY, DatasetError
from .model import Suite
from .pins import scanner_entry
from .provenance import environment
from .runner import execute
from .scoring import aggregate, covers, score_suite
from .validate import validate_bundle

ROOT = Path(__file__).resolve().parent.parent


def _kv(items: list[str] | None) -> dict[str, str]:
    out = {}
    for item in items or []:
        k, _, v = item.partition("=")
        if not v:
            raise SystemExit(f"expected NAME=PATH, got {item!r}")
        out[k] = v
    return out


def _bytecode_inputs(args: argparse.Namespace, suites: list[Suite]) -> dict[str, str]:
    explicit = _kv(args.suite_bytecode)
    java_suites = [s.suite_id for s in suites if any(c.language == "java" for c in s.cases)]
    unknown = explicit.keys() - set(java_suites)
    if unknown:
        raise ValueError("--suite-bytecode expects Java suite IDs from this dataset: " + ", ".join(sorted(unknown)))
    inputs = {}
    for suite_id in java_suites:
        if args.suite and suite_id not in args.suite:
            continue
        path = explicit.get(suite_id, args.bytecode)
        if path is None:
            continue
        bc = Path(path).resolve()
        if not (bc / "classes").is_dir() or not (bc / "classpath.txt").is_file():
            raise ValueError(f"bytecode for {suite_id} at {bc} needs classes/ and classpath.txt")
        inputs[suite_id] = str(bc)
    return inputs


def _stage(suite: Suite, work: Path) -> tuple[Path, float]:
    """Copy a suite into a neutral directory every scanner scans identically.

    Staging removes VCS metadata and ignore files so no scanner silently skips
    paths (Semgrep, for example, skips files git does not track and honours
    .semgrepignore). It also gives every scanner the same path layout.
    """
    t0 = time.monotonic()
    slug = suite.suite_id.replace("/", "__")
    dest = work / "stage" / slug / "src"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        suite.scan_root,
        dest,
        symlinks=False,
        ignore=shutil.ignore_patterns(".git", ".gitignore", ".semgrepignore", ".nyx", "node_modules"),
    )
    # An explicit, empty ignore file stops Semgrep's built-in default ignores.
    (dest.parent / ".semgrepignore").write_text("# intentionally empty: nyxbench scans every staged file\n")
    return dest, time.monotonic() - t0


def _gz_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6, mtime=0) as fh:
        fh.write(data)


def cmd_run(args: argparse.Namespace) -> int:
    info, loader, mode = REGISTRY[args.dataset]
    ds_manifest = json.loads((ROOT / "manifests" / "datasets.json").read_text())["datasets"][args.dataset]
    ds_root = Path(args.dataset_root).resolve()
    ds_head = git_head(ds_root)
    if ds_head != ds_manifest["commit"] and not args.allow_unpinned:
        print(f"dataset checkout is at {ds_head}, manifest pins {ds_manifest['commit']}", file=sys.stderr)
        return 2
    try:
        suites = loader(ds_root)
    except DatasetError as exc:
        print(f"dataset error: {exc}", file=sys.stderr)
        return 2
    try:
        bytecode_inputs = _bytecode_inputs(args, suites)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.suite:
        suites = [s for s in suites if s.suite_id in args.suite]
    cases = [c for s in suites for c in s.cases]

    manifest = load_manifest(ROOT / "manifests" / "scanners.json")
    overrides, rulesets, commits = _kv(args.scanner_path), _kv(args.ruleset), _kv(args.scanner_commit)
    cache = Path(args.cache).resolve()
    artifacts = {}
    install_seconds = {}
    if args.scanners == "all":
        # Every scanner pinned in the manifest that reads at least one of the
        # dataset's languages. Nightly runs fall back to stable builds below.
        pinned = {k for ch in manifest["channels"].values() for k, v in ch.items() if v}
        wanted = [sid for sid, a in ADAPTERS.items() if sid in pinned and any(covers(a.languages, c) for c in cases)]
    else:
        wanted = args.scanners.split(",")
    excluded = []
    for sid in wanted:
        if sid not in ADAPTERS:
            print(f"unknown scanner {sid!r}", file=sys.stderr)
            return 2
        adapter = ADAPTERS[sid]
        reason = adapter.excluded_datasets.get(args.dataset)
        if reason is None and adapter.needs_bytecode and not bytecode_inputs and any(covers(adapter.languages, c) for c in cases):
            reason = "Compiled Java input is unavailable. Supply --bytecode or --suite-bytecode."
        if reason is not None:
            print(f"leaving out {sid}: {reason}", file=sys.stderr)
            excluded.append({"id": sid, "name": adapter.name, "reason": reason})
            continue
        if not any(covers(adapter.languages, c) for c in cases):
            print(f"{sid} reads {', '.join(adapter.languages or ())} only and this dataset has no such cases", file=sys.stderr)
            return 2
        entry, entry_channel = scanner_entry(manifest, args.channel, sid)
        if not entry and sid in overrides:
            # A local build before the channel has a published one (for example a
            # nightly built from source on this machine). The version comes from
            # the executable itself and the source is recorded as local-override.
            entry = {"version": None, "commit": commits.get(sid), "ruleset": {"id": f"{sid}-builtin"} if sid == "nyx" else {}}
        if not entry:
            print(f"{sid} has no pinned build on the {args.channel} channel", file=sys.stderr)
            return 2
        try:
            art, secs = obtain(sid, entry, entry_channel, cache, overrides.get(sid))
            attach_ruleset(art, entry, rulesets.get(sid), args.allow_unpinned)
        except ArtifactError as exc:
            print(f"artifact error: {exc}", file=sys.stderr)
            return 2
        reported = adapter.probe_version(art)
        if art.version is None:
            art.version = reported
            if art.ruleset and art.ruleset.get("source") == "built-in":
                art.ruleset["version"] = reported
        expected = entry.get("reported_version", art.version)
        if reported != expected:
            print(f"{sid}: manifest expects executable version {expected}, executable reports {reported}", file=sys.stderr)
            return 2
        artifacts[sid] = art
        install_seconds[sid] = round(secs, 3)

    created = datetime.now(timezone.utc)
    config_blob = {
        "dataset": [args.dataset, ds_head],
        "scanners": {k: [a.version, a.commit, a.sha256, (a.ruleset or {}).get("digest"), a.extra.get("plugin_sha256")] for k, a in sorted(artifacts.items())},
        "harness": HARNESS_VERSION,
        "threads": args.threads,
        "timeout": args.timeout,
        "suites": [s.suite_id for s in suites],
        "bytecode_suites": sorted(bytecode_inputs),
    }
    cache_key = "sha256:" + hashlib.sha256(json.dumps(config_blob, sort_keys=True).encode()).hexdigest()
    run_id = f"{created:%Y%m%d-%H%M%S}-{args.channel}-{args.dataset}-{cache_key[7:15]}"
    out = Path(args.out).resolve() / run_id
    out.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix="nyxbench-"))
    print(f"run {run_id}: {len(suites)} suite(s), {len(cases)} cases, scanners {', '.join(artifacts)}")

    staged: dict[str, tuple[Path, float]] = {s.suite_id: _stage(s, work) for s in suites}
    per_case: dict[str, dict] = {c.case_id: {} for c in cases}
    scanner_docs = []
    for sid, art in artifacts.items():
        adapter = ADAPTERS[sid]
        uses_bytecode = adapter.needs_bytecode or adapter.uses_bytecode
        outcomes_all, stats_all = [], {"findings_total": 0, "security_findings": 0, "unscored_findings": 0, "unclassified_on_cases": 0}
        failures, timings, cpu_u, cpu_s, rss, tree = [], [0.0] * args.repeats, 0.0, 0.0, 0, 0
        deterministic: bool | None = True if args.repeats > 1 else None
        normalized_all = []
        config_doc = None
        for suite in suites:
            if not any(covers(adapter.languages, c) for c in suite.cases):
                # Nothing here the scanner reads: score SKIP without running it.
                outcomes, _ = score_suite(suite.cases, [], mode, adapter.languages)
                outcomes_all += outcomes
                for o in outcomes:
                    per_case[o["case_id"]][sid] = [o["outcome"], o["file_outcome"], o["rules"]]
                continue
            stage_dir, _ = staged[suite.suite_id]
            staged_suite = Suite(suite.suite_id, str(stage_dir), suite.language, suite.cases, suite.classes, suite.support_dirs)
            slug = suite.suite_id.replace("/", "__")
            exec_dir = work / "exec" / sid / slug
            findings = None
            first_raw = None
            bytecode = bytecode_inputs.get(suite.suite_id) if uses_bytecode else None
            suite_art = replace(art, extra={**art.extra, "bytecode": bytecode}) if bytecode else art
            missing_bytecode = adapter.needs_bytecode and bytecode is None
            if missing_bytecode:
                failures.append({"suite": suite.suite_id, "repeat": 0, "status": "failed", "exit_code": None,
                                 "error": "Compiled Java input is unavailable for this suite. Supply --suite-bytecode.", "stderr_tail": ""})
            for rep in range(0 if missing_bytecode else args.repeats):
                exec_dir.mkdir(parents=True, exist_ok=True)
                inv = adapter.invocation(suite_art, staged_suite, exec_dir, args.threads)
                if config_doc is None:
                    if uses_bytecode:
                        inv.config["java_bytecode_suites"] = sorted(bytecode_inputs)
                    config_doc = {**inv.config, "digest": inv.digest()}
                out_file = Path(inv.output_file)
                if out_file.exists():
                    out_file.unlink()
                stdout_path = out_file if inv.output_on_stdout else exec_dir / f"stdout.{rep}.txt"
                res = execute(inv.argv, cwd=str(stage_dir.parent), env=inv.env, timeout_s=args.timeout, stdout_path=stdout_path, stderr_path=exec_dir / f"stderr.{rep}.txt")
                timings[rep] += res.wall_seconds
                cpu_u, cpu_s = cpu_u + res.user_cpu_seconds, cpu_s + res.system_cpu_seconds
                rss = max(rss, res.peak_rss_bytes or 0)
                tree = max(tree, res.peak_tree_rss_bytes or 0)
                status, error = res.status, res.error
                raw = out_file.read_bytes() if out_file.exists() else b""
                if status == "ok" and res.exit_code not in adapter.success_exit_codes():
                    status, error = "crashed", f"exit code {res.exit_code}"
                parsed = None
                if status == "ok":
                    try:
                        parsed = adapter.parse(raw, staged_suite)
                    except MalformedOutput as exc:
                        status, error = "malformed_output", str(exc)
                if status != "ok":
                    stderr_tail = (exec_dir / f"stderr.{rep}.txt").read_bytes()[-2000:].decode(errors="replace")
                    failures.append({"suite": suite.suite_id, "repeat": rep, "status": status, "exit_code": res.exit_code, "error": error, "stderr_tail": stderr_tail})
                    log_dst = out / "logs" / sid / f"{slug}.{rep}.stderr.txt"
                    log_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(exec_dir / f"stderr.{rep}.txt", log_dst)
                    break  # a failed suite is not re-run; it is reported
                if rep == 0:
                    findings, first_raw = parsed, raw
                    _gz_write(out / "raw" / sid / f"{slug}.json.gz", raw)
                    log_dst = out / "logs" / sid / f"{slug}.stderr.txt"
                    log_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(exec_dir / f"stderr.{rep}.txt", log_dst)
                else:
                    sig = lambda fs: sorted((f.path, f.line, f.rule_id) for f in fs)  # noqa: E731
                    if sig(parsed) != sig(findings):
                        deterministic = False
            if failures and any(f["suite"] == suite.suite_id for f in failures):
                findings = None
            outcomes, stats = score_suite(suite.cases, findings, mode, adapter.languages)
            outcomes_all += outcomes
            for k in stats_all:
                stats_all[k] += stats[k]
            if findings is not None:
                normalized_all += [f.to_json() | {"suite": suite.suite_id} for f in findings]
            for o in outcomes:
                per_case[o["case_id"]][sid] = [o["outcome"], o["file_outcome"], o["rules"]]
            del first_raw
        _gz_write(out / "findings" / f"{sid}.json.gz", json.dumps(normalized_all, separators=(",", ":")).encode())
        failed_suites = {f["suite"] for f in failures}
        run_suites = [s for s in suites if any(covers(adapter.languages, c) for c in s.cases)]
        status = "ok" if not failures else ("failed" if len(failed_suites) == len(run_suites) else "partial")
        valid_timings = timings if not failures else []
        scanner_docs.append(
            {
                "id": sid,
                "name": adapter.name,
                "homepage": adapter.homepage,
                "license": adapter.license,
                "version": art.version,
                "commit": art.commit,
                "channel": art.channel,
                "artifact": {"source": art.source, "sha256": art.sha256, "install_seconds": install_seconds[sid], **({"plugin": art.extra["plugin_source"], "plugin_sha256": art.extra["plugin_sha256"]} if "plugin_sha256" in art.extra else {})},
                "coverage": {
                    "languages": list(adapter.languages) if adapter.languages else None,
                    "cases": sum(covers(adapter.languages, c) for c in cases),
                    "of": len(cases),
                },
                "ruleset": {k: v for k, v in (art.ruleset or {}).items() if k != "path"},
                "config": config_doc,
                "status": status,
                "failures": failures,
                "timing": {
                    "scan_seconds_median": round(statistics.median(valid_timings), 3) if valid_timings else None,
                    "scan_seconds_min": round(min(valid_timings), 3) if valid_timings else None,
                    "scan_seconds_max": round(max(valid_timings), 3) if valid_timings else None,
                    "scan_seconds_stdev": round(statistics.stdev(valid_timings), 3) if len(valid_timings) > 1 else None,
                    "samples": [round(t, 3) for t in valid_timings],
                    "user_cpu_seconds": round(cpu_u / max(args.repeats, 1), 3),
                    "system_cpu_seconds": round(cpu_s / max(args.repeats, 1), 3),
                },
                "memory": {"peak_rss_bytes": rss or None, "peak_tree_rss_bytes": tree or None},
                "findings": stats_all,
                "deterministic": deterministic,
                "metrics": aggregate(cases, outcomes_all, "outcome"),
                "file_level_metrics": aggregate(cases, outcomes_all, "file_outcome")["overall"],
            }
        )

    overall_status = "complete" if all(s["status"] == "ok" for s in scanner_docs) else "partial"
    run_doc = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "channel": args.channel,
        "status": overall_status,
        "label": args.label,
        "harness": {"version": HARNESS_VERSION, "commit": git_head(ROOT)},
        "cache_key": cache_key,
        "environment": environment(args.runner_label),
        "dataset": {
            "id": info.id,
            "title": info.title,
            "upstream": info.upstream,
            "license": info.license,
            "first_party": info.first_party,
            "languages": sorted({c.language for c in cases}),
            "scoring_mode": mode,
            "scoring": info.scoring,
            "description": info.description,
            "commit": ds_head,
            "version": ds_manifest.get("version"),
            "pinned": ds_head == ds_manifest["commit"],
            "case_count": len(cases),
            "vulnerable": sum(c.vulnerable for c in cases),
            "safe": sum(not c.vulnerable for c in cases),
            "staging_seconds": round(sum(v[1] for v in staged.values()), 3),
            "suites": [{"id": s.suite_id, "language": s.language, "cases": len(s.cases), "classes": list(s.classes)} for s in suites],
        },
        "measurement": {
            "repeats": args.repeats,
            "threads": args.threads,
            "timeout_seconds": args.timeout,
            "sequential": True,
            "scan_kind": "cold",
            "notes": "Scanners run one at a time on the same machine with no other benchmark work. Scan time excludes install and dataset staging. Accuracy comes from the first repeat; later repeats only add timing samples and a determinism check.",
        },
        "scanners": scanner_docs,
        "excluded_scanners": excluded,
        "files": {"cases": "cases.json", "findings": {s: f"findings/{s}.json.gz" for s in artifacts}},
    }
    cases_doc = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "run_id": run_id,
        "scanners": list(artifacts),
        "fields": ["outcome", "file_outcome", "rules"],
        "cases": [
            {
                "id": c.case_id,
                "suite": c.suite,
                "path": c.path,
                "language": c.language,
                "category": c.category,
                "cwe": c.cwe,
                "vulnerable": c.vulnerable,
                "results": per_case[c.case_id],
            }
            for c in cases
        ],
    }
    (out / "run.json").write_text(json.dumps(run_doc, indent=1) + "\n")
    (out / "cases.json").write_text(json.dumps(cases_doc, separators=(",", ":")) + "\n")
    problems = validate_bundle(run_doc, cases_doc)
    if problems:
        print("bundle failed validation:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 3
    shutil.rmtree(work, ignore_errors=True)
    for s in scanner_docs:
        m = s["metrics"]["overall"]
        print(f"  {s['id']:11} {s['status']:8} n={s['coverage']['cases']} P={m['precision']} R={m['recall']} F1={m['f1']} FPR={m['fpr']} t={s['timing']['scan_seconds_median']}s")
    print(f"wrote {out}")
    return 0 if overall_status == "complete" else 1


def cmd_validate(args: argparse.Namespace) -> int:
    bad = 0
    for p in args.paths:
        d = Path(p)
        run_doc = json.loads((d / "run.json").read_text())
        cases_doc = json.loads((d / "cases.json").read_text())
        problems = validate_bundle(run_doc, cases_doc)
        for msg in problems:
            print(f"{d}: {msg}")
        bad += bool(problems)
    return 1 if bad else 0


def cmd_index(args: argparse.Namespace) -> int:
    """Write results/index.json: one summary row per run, newest first."""
    from .publish import build_index

    root = Path(args.results)
    index = build_index(root)
    (root / "index.json").write_text(json.dumps(index, indent=1) + "\n")
    print(f"indexed {len(index['runs'])} run(s)")
    return 0


def cmd_datasets(args: argparse.Namespace) -> int:
    for k, (info, _, mode) in REGISTRY.items():
        print(f"{k:20} {mode:6} first_party={info.first_party!s:5} {info.title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nyxbench", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run scanners against a dataset and write a result bundle")
    r.add_argument("--dataset", required=True, choices=sorted(REGISTRY))
    r.add_argument("--dataset-root", required=True)
    r.add_argument("--suite", action="append", help="only these suite ids (repeatable)")
    r.add_argument("--channel", default="stable", choices=["stable", "nightly"])
    r.add_argument("--scanners", default="all", help="comma-separated ids, or 'all': every pinned scanner that reads the dataset's languages")
    r.add_argument("--scanner-path", action="append", help="NAME=PATH local executable (recorded as local-override)")
    r.add_argument("--scanner-commit", action="append", help="NAME=SHA source commit of a --scanner-path build that has no manifest entry")
    r.add_argument("--ruleset", action="append", help="NAME=PATH checkout of the scanner's pinned rule repository")
    r.add_argument("--bytecode", help="compiled dataset for bytecode scanners: DIR with classes/ and classpath.txt")
    r.add_argument("--suite-bytecode", action="append", help="SUITE=DIR compiled Java input for one suite, overriding --bytecode (repeatable)")
    r.add_argument("--cache", default=".cache/artifacts")
    r.add_argument("--out", default="results/runs")
    r.add_argument("--threads", type=int, default=4)
    r.add_argument("--repeats", type=int, default=1)
    r.add_argument("--timeout", type=float, default=3600)
    r.add_argument("--runner-label", default="local")
    r.add_argument("--label", default=None)
    r.add_argument("--allow-unpinned", action="store_true", help="accept checkouts that differ from the manifest (recorded)")
    r.set_defaults(fn=cmd_run)

    v = sub.add_parser("validate", help="validate result bundles")
    v.add_argument("paths", nargs="+")
    v.set_defaults(fn=cmd_validate)

    i = sub.add_parser("index", help="rebuild results/index.json")
    i.add_argument("--results", default="results")
    i.set_defaults(fn=cmd_index)

    d = sub.add_parser("datasets", help="list datasets")
    d.set_defaults(fn=cmd_datasets)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
