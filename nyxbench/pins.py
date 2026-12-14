"""Resolve scanner and external ruleset pins consistently with benchmark runs."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def scanner_entry(manifest: dict, channel: str, scanner: str) -> tuple[dict | None, str]:
    entry = manifest["channels"][channel].get(scanner)
    if not entry and channel == "nightly" and scanner != "nyx":
        # Nightly compares Nyx's nightly build with pinned stable releases
        # where the other scanners do not have a nightly build.
        return manifest["channels"]["stable"].get(scanner), "stable"
    return entry, channel


def external_rulesets(manifest: dict, channel: str, scanners: str) -> list[str]:
    if scanners == "all":
        ids = dict.fromkeys(sid for entries in manifest["channels"].values() for sid in entries)
    else:
        ids = dict.fromkeys(scanners.split(","))
    external = []
    for sid in ids:
        entry, _ = scanner_entry(manifest, channel, sid)
        ruleset = (entry or {}).get("ruleset") or {}
        if ruleset.get("repo"):
            external.append(sid)
    return external


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=["list", "pin"])
    p.add_argument("channel", choices=["stable", "nightly"])
    p.add_argument("scanners")
    args = p.parse_args()
    manifest = json.loads((Path(__file__).resolve().parent.parent / "manifests/scanners.json").read_text())
    if args.operation == "list":
        print(" ".join(external_rulesets(manifest, args.channel, args.scanners)))
    else:
        entry, _ = scanner_entry(manifest, args.channel, args.scanners)
        rules = (entry or {}).get("ruleset") or {}
        if not rules.get("repo") or not rules.get("commit"):
            p.error(f"{args.channel}/{args.scanners} has no pinned external ruleset")
        print(rules["repo"], rules["commit"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
