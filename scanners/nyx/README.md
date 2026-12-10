# Nyx adapter

* Code: `nyxbench/adapters/nyx.py`
* Stable build: the official `v0.9.0` release asset for linux-x86_64, verified
  by SHA-256 (`manifests/scanners.json`).
* Nightly build: compiled from `getnyx/nyx` `master` by `build-scanners.yml`,
  smoke-tested, and published as a prerelease before it is benchmarked.
* Invocation: `nyx scan <root> --format json --quiet --no-verify --all --index off
  --engine-profile deep`, with `RAYON_NUM_THREADS` set to the run's thread count.
* Security findings: `category == "Security"`.
* Classes: Nyx 0.9.0 emits no CWE. Classes come from the sink capability bits
  (`evidence.sink_caps`, defined in Nyx's `src/labels/types.rs`) and, where the
  bits say nothing, from the rule id (`RULE_TOKEN_CLASSES`). Both tables are in
  the adapter and covered by `tests/test_adapters.py`.
* Exit codes 0 and 1 are success (1 means a severity threshold was met).
