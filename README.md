# Nyx benchmarks

Reproducible, published benchmarks of [Nyx](https://getnyx.io) against other
free static analysers (OpenGrep, Semgrep CE, CodeQL, Joern, the Clang Static
Analyzer and more), each run in its strongest supported configuration, and the workflow that runs scans for [demo.getnyx.io](https://demo.getnyx.io).

Results are shown at [benchmark.getnyx.io](https://benchmark.getnyx.io). Every number there comes from a run
directory in `results/runs/`, produced by a workflow in this repository from
pinned scanners, pinned rules and pinned datasets. How cases are scored, how
time and memory are measured and what the limitations are is in
[METHODOLOGY.md](METHODOLOGY.md).

## Layout

| Path | What it is |
|---|---|
| `nyxbench/` | The harness: dataset loaders, scanner adapters, process runner, scoring, bundle validation (Python standard library only) |
| `manifests/scanners.json` | Pinned scanner builds and rule repositories per channel (stable, nightly) |
| `manifests/datasets.json` | Pinned dataset repositories and commits |
| `scanners/<id>/` | Notes on each scanner adapter |
| `datasets/<id>/` | Notes on each dataset and how it is labelled |
| `schemas/` | JSON Schemas for the published files |
| `results/` | Published run bundles and `index.json` |
| `scripts/` | Fetching, candidate builds, staging, upload and signed callbacks |
| `.github/workflows/` | CI, version resolution, scanner builds, benchmark runs, publication, demo scans |

## Running locally

Requires Python 3.11+, git and Linux x86_64.

```sh
python3 -m unittest discover -s tests -t .
python3 -m nyxbench datasets
scripts/fetch-dataset.sh dataset benchproctor-js-ts .work/dataset
scripts/fetch-dataset.sh ruleset semgrep .work/rules/semgrep
scripts/fetch-dataset.sh ruleset opengrep .work/rules/opengrep
python3 -m nyxbench run --dataset benchproctor-js-ts --dataset-root .work/dataset \
  --ruleset semgrep=.work/rules/semgrep --ruleset opengrep=.work/rules/opengrep
python3 -m nyxbench validate results/runs/<run_id>
python3 -m nyxbench index --results results
```

Scanners are downloaded from their upstream release pages into `--cache` and
checked against the SHA-256 in the manifest. Use
`--scanner-path nyx=/path/to/nyx` to test a local build; the result is then
labelled `local-override` and is never published.

## Workflows

| Workflow | Trigger | Permissions | Secrets |
|---|---|---|---|
| `ci.yml` | push, pull request | read | none |
| `resolve-versions.yml` | daily | read, `actions: write` to dispatch | none |
| `build-scanners.yml` | dispatch | build: read; promote: `contents: write` | none |
| `benchmark-stable.yml` | weekly, manifest change | read | none |
| `benchmark-nightly.yml` | daily | read | none |
| `reproduce-benchmark.yml` | manual | read | none |
| `publish-results.yml` | benchmark run finished on `main` | `contents: write` | `results-publication` environment: R2 and ingest keys |
| `demo-scan.yml` | dispatched by the website | scan: `contents: read` | none; the website downloads the snapshot artifact with its own token |

Scan jobs never hold secrets. Every action is pinned to a full commit SHA.
See [SECURITY.md](SECURITY.md).

## Licences

The harness, workflows and published results in this repository are
GPL-3.0-or-later, the same as Nyx. See [LICENSE](LICENSE).

Scanners, rules and datasets keep their own licences and are fetched from
upstream at run time; none is redistributed here. Published results contain rule
ids, file paths within datasets and counts, not rule or dataset content.
