# Benchmark methodology

This document is the contract behind every number on benchmark.getnyx.io. If the
harness and this document disagree, the harness is wrong and the result is not
published.

## What is compared

| Scanner | Build | Rules |
|---|---|---|
| Nyx | Official release binary (stable) or a build from `master` (nightly) | Compiled into the binary |
| OpenGrep | Official release binary | `opengrep/opengrep-rules` at a pinned commit |
| Semgrep CE | Official PyPI wheel, installed in a fresh virtualenv | `semgrep/semgrep-rules` at a pinned commit |
| Sighthound | Built with `cargo install --locked` from `Corgea/Sighthound` at a pinned commit | Built in |
| SpotBugs + Find Security Bugs | Official SpotBugs release tarball, Find Security Bugs plugin jar from Maven Central | Built in (plugin) |
| Bandit | Official PyPI wheel with pinned dependencies | Built in |
| gosec | Official release binary | Built in |
| njsscan | Official PyPI wheel with pinned dependencies | Built in |
| Cppcheck | Built with CMake from `danmar/cppcheck` at a pinned release commit | Built in |
| Flawfinder | Official PyPI wheel | Built in |

Each scanner is scored only on the languages it reads (see Coverage below):
Bandit on Python, gosec on Go, njsscan on JavaScript and TypeScript,
SpotBugs + Find Security Bugs on Java (from compiled bytecode), Cppcheck and
Flawfinder on C and C++, Sighthound on
Python, JavaScript, TypeScript, Java, Go, C#, Ruby and PHP. Nyx, Semgrep CE and
OpenGrep are scored on every case.

Every artifact is pinned by version and SHA-256 in `manifests/scanners.json`, and
every rule repository by commit. The harness refuses to run with an artifact or
rule checkout that does not match the manifest, unless `--allow-unpinned` is
given, and then the result records the difference.

Semgrep CE runs with the local `semgrep-rules` checkout, not the Semgrep
Registry. Registry rule packs (for example `p/default`) change continuously, need
network access during the scan and cannot be pinned, so they cannot produce a
reproducible result. This means the Semgrep numbers here describe Semgrep CE with
the public rule repository, which is not the same as Semgrep's commercial
products or Pro rules. The same applies to OpenGrep and its rule repository.

Only rules for the languages in a suite are loaded (`nyxbench/adapters/semgrep_family.py`,
`RULE_DIRS`). Mixed-language datasets load every language's rules.

## Configuration

Each scanner runs with its documented defaults plus only the flags needed to get
complete, machine-readable output. The exact argv, environment and a digest of
both are stored in every result (`scanners[].config`).

* **Nyx:** `nyx scan <root> --format json --quiet --no-verify --all --index off`.
  `--all` turns off Nyx's console output budgets (for example the cap on
  low-severity findings), which otherwise hide findings from the JSON output as
  well. On OWASP BenchmarkJava, Nyx 0.9.0 reports 1241 findings by default and
  1424 with `--all`. `--no-verify` disables dynamic verification, which would
  execute code. `--index off` avoids writing a cache into the scanned tree.
* **Semgrep CE:** `semgrep scan --json --metrics=off --disable-version-check
  --no-git-ignore --timeout 30 --jobs N --config <rule dirs> <root>`.
* **OpenGrep:** the same flags as Semgrep CE without `--metrics` and
  `--disable-version-check`, which OpenGrep does not accept.
* **Sighthound:** `sighthound <root> -o json --include-test-fixtures
  --skip-minified false --threads N`. The two switches stop it skipping test
  directories and minified files, which it does by default.
* **SpotBugs + Find Security Bugs:** `spotbugs -textui -quiet -effort:max -low
  -pluginList <plugin> -auxclasspath <cp> -sourcepath <root> -xml:withMessages`
  over classes built by `scripts/build-java-bytecode.sh` (Maven compile, tests
  skipped). Build time is not part of the scan time. Only findings in SpotBugs'
  `SECURITY` category are scored.
* **Bandit:** `bandit -r <root> -f json -q`.
* **gosec:** `gosec -fmt json -quiet -no-fail -concurrency=N ./...`, run from the
  suite root with module downloads switched off (`GOPROXY=off`).
* **njsscan:** `njsscan --json <root>`.
* **Cppcheck:** `cppcheck --enable=warning --xml --xml-version=2 --quiet
  --max-configs=1 -jN <root>`. Cppcheck has no security category, so findings
  of severity `error` and `warning` are scored and style, performance and
  portability notes are not. One preprocessor configuration per file is
  checked, which keeps Juliet's flawed and fixed parts both in view.
* **Flawfinder:** `flawfinder --csv --dataonly --quiet <root>`, at its default
  minimum risk level. Every hit is scored.

Before scanning, each suite is copied to a neutral directory without `.git`,
`.gitignore` or `.semgrepignore` files (an empty `.semgrepignore` is written), so
no scanner skips benchmark files because of the dataset's own ignore rules.

No scanner is tuned for a dataset. Rules are not added, removed or edited, and no
finding is filtered by anything other than the published scoring rules below.

## Datasets

| Dataset | Upstream | Licence | Cases | Scoring | First party |
|---|---|---|---|---|---|
| OWASP Benchmark (Java) | OWASP-Benchmark/BenchmarkJava v1.2 | GPL-2.0 | 2740 | class | no |
| BenchProctor JS/TS | TheAuditorTool/BenchProctor 2026.12.01 | Apache-2.0 | 2880 (8 suites) | class | no |
| Nyx corpus | getnyx/nyx `tests/benchmark` | GPL-3.0-or-later | 1141 | file | **yes** |
| CVE replay | getnyx/nyx `tests/benchmark/cve_corpus` | per advisory | 146 | file | **yes** |
| BenchProctor Go | TheAuditorTool/BenchProctor 2026.12.01 | Apache-2.0 | 1200 (4 suites) | class | no |
| BenchProctor Rust | TheAuditorTool/BenchProctor 2026.12.01 | Apache-2.0 | 1200 (4 suites) | class | no |
| BenchProctor Python | TheAuditorTool/BenchProctor 2026.12.01 | Apache-2.0 | 2160 (7 suites) | class | no |
| OWASP Benchmark (Python) | OWASP-Benchmark/BenchmarkPython v0.1 | GPL-3.0 | 1230 | class | no |
| Juliet C/C++ | NIST Juliet 1.3, arichardson/juliet-test-suite-c mirror | public domain / CC0-1.0 | 66518 (16 suites) | file, by function | no |
| Snyk VulnBench | snyk-labs/snyk-vulnbench, 2.0 ground truth | Apache-2.0 | 104 flows in 20 apps | class, recall only | no |

Datasets are fetched at a pinned commit by `scripts/fetch-dataset.sh` and never
copied into this repository. BenchProctor's published checksums are verified.
Each dataset's notes are in `datasets/<id>/README.md`.

**First-party datasets are marked as such everywhere they appear.** The Nyx
corpus and the CVE replay set are maintained by the Nyx project and used to
develop Nyx. Nyx is expected to do well on them, and its results there say more
about regressions than about how it compares. The pinned corpus commit is newer
than the Nyx 0.9.0 release, so the stable Nyx build may miss cases added after
its release; that is reported, not corrected.

## Scoring

A case is one labelled file, or line ranges in files (Juliet, VulnBench):
vulnerable or safe, with a vulnerability class.

* Only findings the scanner marks as security findings count. For Nyx that is
  `category == "Security"`; for Semgrep CE and OpenGrep it is
  `metadata.category == "security"`.
* A finding belongs to a case when its path, relative to the suite root, equals
  the case's file. Findings on other files (helpers, shared code) are counted as
  `unscored_findings` and affect no metric.
* A case is one decision. Ten findings on one file count once.
* **Class-aware scoring (headline, OWASP and BenchProctor):** a vulnerable case is a
  true positive when a finding on its file names the case's class, otherwise a
  false negative. A safe case is a false positive when a finding on its file
  names the case's class, otherwise a true negative.
* **File-level scoring (secondary, and the only mode for the first-party sets,
  whose safe files carry no class):** any security finding on the file decides the
  case. File-level numbers are always shown next to class-aware ones, never
  instead of them.
* Classes come from CWE families (`nyxbench/classes.py`), following
  BenchProctor's scorer 2.0 families (for example CWE-22 to CWE-40 are path
  traversal, CWE-89 and CWE-564 are SQL injection). Semgrep CE and OpenGrep
  rules carry CWEs in their metadata. Nyx 0.9.0 output carries no CWE, so its
  findings are mapped through the sink capability bits in `evidence.sink_caps`
  and the rule id (`nyxbench/adapters/nyx.py`). The mapping is published and
  unit-tested; a finding that maps to no class can never be a true positive in
  class-aware mode, and the count of such findings on case files is published
  as `unclassified_on_cases`.

* **Coverage:** a scanner that only reads some languages is scored only on
  cases in those languages. The rest are `SKIP`: left out of its counts,
  reported as `skipped`, and its row says how many cases it covered. A
  Python-only tool is not charged with misses on Java files it never claims to
  read. A dataset none of a scanner's languages appear in is not run for it.
* **Regions:** where a case is a line range rather than a file, only findings
  inside the range decide it. Juliet keeps a flawed function and its fixed
  twins in one file, so the flawed part is one vulnerable case and the fixed
  parts one safe case; a finding in a fixed function is a false positive even
  though the file also holds the flaw. Juliet's test driver (`INCLUDEMAIN`) is
  not scored.
* **Recall only:** Snyk VulnBench labels real flows in real applications and
  has no safe cases, so there is nothing to be wrong about and precision, F1
  and FPR are not reported. A flow is found when a finding that names its
  class lands within 2 lines of its sink, the tolerance VulnBench's own scorer
  uses. Its leaderboard ranks by recall.

Metrics: precision, recall, F1, false-positive rate and Youden's J
(recall − FPR, the OWASP Benchmark score). A rate whose denominator is zero is
reported as `null` and shown as "n/a", never as 0. Precision is also `null`
when no safe cases were scored, because it would read 1.0 for any scanner that
finds anything.

## Failures

A suite whose scan fails, times out, crashes or produces output that does not
parse is not scored. Its cases are reported as `ERROR`, excluded from every rate,
and listed in `scanners[].failures` with the exit code and the reason. A failed
scan never counts as "no findings", and never reports a scan time. Partial
results are published with the run status `partial`.

Scanner-reported errors that do not stop the scan (for example a parse error on
one file) are recorded in the raw output and counted, but do not change
scoring.

## Timing and memory

* Each scanner runs `--repeats` times (3 on CI) on the same runner, sequentially,
  after the others; the median wall time is the headline and min, max and
  standard deviation are published.
* Wall time is measured by the harness around the process; CPU time comes from
  `wait4`; peak memory is the largest resident set of the scanner's process tree,
  sampled every 50 ms from `/proc` (so short spikes can be missed).
* Thread counts are set explicitly (`--jobs` for Semgrep/OpenGrep,
  `RAYON_NUM_THREADS` for Nyx) and recorded.
* The runner (CPU model, core count, memory, OS image, cgroup limits) is recorded.
  Timings are only comparable within one run. Shared CI runners vary, so small
  differences are noise.
* Results are deterministic when repeated runs produce the same findings; the
  result says when they do not.

## Reproducing a result

Every run directory under `results/runs/` contains `run.json` with the exact
scanner, rule and dataset commits, argv and environment digests. To reproduce:

```sh
python3 -m nyxbench datasets
scripts/fetch-dataset.sh dataset owasp-java .work/dataset
scripts/fetch-dataset.sh ruleset semgrep .work/rules/semgrep
scripts/fetch-dataset.sh ruleset opengrep .work/rules/opengrep
python3 -m nyxbench run --dataset owasp-java --dataset-root .work/dataset \
  --ruleset semgrep=.work/rules/semgrep --ruleset opengrep=.work/rules/opengrep \
  --repeats 3 --threads 4
python3 -m nyxbench validate results/runs/<run_id>
```

or dispatch `reproduce-benchmark.yml` with the dataset and channel.

## Known limitations

* Directory scans: the harness scans each suite as one directory, the way people
  run these tools. Nyx's own corpus harness scans each case in isolation, so
  Nyx's numbers here can differ from the corpus's `RESULTS.md`.
* No CWE in Nyx output means Nyx cannot be scored by BenchProctor's official
  scorer; this harness's own class mapping is used for every scanner instead,
  so the comparison is like-for-like.
* Test suites are synthetic. Good results on them are necessary, not
  sufficient, for real-world quality.
* Nightly builds exist only for Nyx (built from source). OpenGrep and Semgrep CE
  have no comparable nightly artifacts, so nightly results compare Nyx nightly
  against their latest stable releases and say so.
