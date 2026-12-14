# Benchmark methodology

This document is the contract behind every number on benchmark.getnyx.io. If the
harness and this document disagree, the harness is wrong and the result is not
published.

## What is compared

| Scanner | Build | Rules |
|---|---|---|
| Nyx | Official release binary (stable) or a build from `master` (nightly) | Compiled into the binary |
| OpenGrep | Official release binary | Pinned `opengrep/opengrep-rules` and the C/C++ pack from `0xdea/semgrep-rules` |
| Semgrep CE | Official PyPI wheel, installed in a fresh virtualenv | Pinned `semgrep/semgrep-rules` and the C/C++ pack from `0xdea/semgrep-rules` |
| Sighthound | Built with `cargo install --locked` from `Corgea/Sighthound` at a pinned commit | Built in |
| SpotBugs + Find Security Bugs | Official SpotBugs release tarball, Find Security Bugs plugin jar from Maven Central | Built in (plugin) |
| Bandit | Official PyPI wheel with pinned dependencies | Built in |
| gosec | Official release binary | Built in |
| njsscan | Official PyPI wheel with pinned dependencies | Built in |
| Cppcheck | Built with CMake from `danmar/cppcheck` at a pinned release commit | Built in |
| Flawfinder | Official PyPI wheel | Built in |
| CodeQL | Official CodeQL bundle (`github/codeql-action` release), CLI and query packs together | Each language's `security-extended` suite from the bundle |
| Joern | Official `joern-cli` release zip | Query database `querydb.zip` from the same Joern release |
| Clang Static Analyzer | `clang` from the official LLVM release tarball | Built in |
| AppThreat Atom | [Official v4.0.7 native binary and JVM bundle](https://github.com/AppThreat/atom/releases/tag/v4.0.7), with pinned parser tools and EDG | Built-in security reachability tags and C/C++ memory-safety checks |

Scored languages depend on the pinned checks and their input requirements.
Bandit covers Python, gosec covers Go, and njsscan covers JavaScript and
TypeScript. Find Security Bugs covers Java when class files are available.
Cppcheck, Flawfinder, and Clang Static Analyzer cover C and C++. Atom runs
security reachability on C, C++, Java, JavaScript, TypeScript, PHP, Python,
and Ruby, with additional memory-safety checks on C and C++. The pinned Joern
query database covers C, C++, Java, and PHP among the dataset languages. Its
Android, Kotlin, and native binary rules have no corresponding labelled
inputs in these datasets. CodeQL covers C, C++, C#, Go, Java, JavaScript,
TypeScript, Python, Ruby, and Rust. Sighthound covers Python, JavaScript,
TypeScript, Java, Go, C#, Ruby, and PHP. Nyx covers every labelled language.
Semgrep CE and OpenGrep cover C, C++, Go, Java, JavaScript, PHP, Python, Ruby,
Rust, and TypeScript.

CodeQL is not run on Juliet C/C++. CodeQL's licence allows analysis of
open-source code only, which it defines as code under an OSI-approved licence;
Juliet is a US government work in the public domain (CC0-1.0 elsewhere), which
is not an OSI licence. The Juliet result records this under
`excluded_scanners` instead of scoring CodeQL as having found nothing. Every
other dataset is under an OSI licence (GPL-2.0, GPL-3.0, Apache-2.0), or, for
the CVE replay set, is reduced from open-source projects under their own
licences.

Every artifact is pinned by version and SHA-256 in `manifests/scanners.json`, and
every rule repository by commit. The harness refuses to run with an artifact or
rule checkout that does not match the manifest, unless `--allow-unpinned` is
given, and then the result records the difference.

Semgrep CE and OpenGrep load rules from their local, pinned upstream checkouts.
For C and C++, both also load `rules/c` from `0xdea/semgrep-rules` v2.0.0 (MIT)
at commit `813911896cd6fc31f8fc0c812246bd2591245867`. The harness fetches that
commit's ZIP from GitHub codeload, verifies its SHA-256, and records the
repository, commit, and digest in the result. The pinned pack provides 49 C++
security checks in both engines.

Single-language suites load the corresponding upstream rule directories.
Mixed-language suites load the upstream directories for every benchmark
language. A suite with labelled C or C++ cases also loads the supplemental
C/C++ directory (`nyxbench/adapters/semgrep_family.py`).

## Configuration

Each scanner runs in the strongest configuration its project documents as
supported: its deepest analysis mode and its complete security rule set, at the
reporting thresholds it uses by default. Experimental modes (anything its
documentation calls experimental, alpha or unsupported) are left off, and so is
anything that executes the scanned code. Beyond that, only the flags needed for
complete, machine-readable output are added. The exact argv, environment and a
digest of both are stored in every result (`scanners[].config`).

* **Nyx:** `nyx scan <root> --format json --quiet --no-verify --all --index off
  --engine-profile deep`. The `deep` profile is Nyx's strongest: on top of the
  default engine (SSA taint, abstract interpretation, context-sensitive
  inlining) it turns on symbolic execution, within and across functions and
  files, and demand-driven backwards taint. `--all` turns off Nyx's console output budgets
  (for example the cap on low-severity findings), which otherwise hide findings
  from the JSON output as well. `--no-verify` disables dynamic verification,
  which would execute code. `--index off` avoids writing a cache into the
  scanned tree. The SMT solver (Z3) is not used: the official release binaries
  are built without it, and `deep` leaves it off even in a build that has it.
  We checked that this costs nothing: a nightly build with the `smt` feature,
  run with `--engine-profile deep --smt`, reported exactly the same findings as
  the same build without `--smt` on OWASP Java, OWASP Python, BenchProctor
  JS/TS and the CVE replay set, in the same time to within a few percent.
* **Semgrep CE:** `semgrep scan --json --metrics=off --disable-version-check
  --no-git-ignore --timeout 30 --jobs N --config <rule dirs> <root>`. Semgrep
  CE has no cross-function or cross-file taint mode; those are part of Semgrep's
  commercial engine, so this is already its strongest configuration.
* **OpenGrep:** the same flags as Semgrep CE without `--metrics` and
  `--disable-version-check`, which OpenGrep does not accept, plus
  `--taint-intrafile --enable-interfile --interfile-depth=-1`.
  `--taint-intrafile` runs every taint rule inter-procedurally within each
  file; `--enable-interfile` adds cross-file taint for the rules that declare
  `interfile: true` (71 of the 242 taint rules in the pinned `opengrep-rules`);
  `--interfile-depth=-1` lifts the cross-file call-depth limit (default 3).
* **Sighthound:** `sighthound <root> -o json --include-test-fixtures
  --skip-minified false --threads N`. The two switches stop it skipping test
  directories and minified files, which it does by default.
* **SpotBugs + Find Security Bugs:** `spotbugs -textui -quiet -effort:max -low
  -pluginList <plugin> -auxclasspath <cp> -sourcepath <root> -xml:withMessages`
  over classes built by `scripts/build-java-bytecode.sh` for OWASP Java and
  each of Snyk VulnBench's two Java projects. Maven compiles main sources and
  skips tests before timing starts. The first-party Java snippets and replay
  pairs lack pinned per-case build inputs, so their runs record this scanner's
  exclusion. Only findings in SpotBugs' `SECURITY` category are scored.
* **Bandit:** `bandit -r <root> -f json -q`.
* **gosec:** `gosec -fmt json -quiet -no-fail -enable-audit -tests
  -concurrency=N ./...`, run from the suite root with module downloads switched
  off (`GOPROXY=off`). Audit mode turns on gosec's additional checks; `-tests`
  stops it skipping test files.
* **njsscan:** `njsscan --json --config <extensions> <root>`, using the
  upstream `nodejs-extensions` setting to add `.ts` and `.tsx` to its default
  JavaScript extensions. The pinned scanner detects its built-in JavaScript
  patterns on supported TypeScript syntax.
* **Cppcheck:** `cppcheck --enable=warning --check-level=exhaustive --xml
  --xml-version=2 --quiet --max-configs=1 -jN <root>`. The exhaustive check
  level is Cppcheck's deepest value-flow analysis. Cppcheck has no security category, so findings
  of severity `error` and `warning` are scored and style, performance and
  portability notes are not. One preprocessor configuration per file is
  checked, which keeps Juliet's flawed and fixed parts both in view.
* **Flawfinder:** `flawfinder --csv --dataonly --quiet <root>`, at its default
  minimum risk level. Every hit is scored. Flawfinder is lexical and has no
  deeper mode.
* **CodeQL:** for each CodeQL language with files in the suite,
  `codeql database create --language=<lang> --source-root <root>` followed by
  `codeql database analyze <db>
  codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls
  --format=sarif-latest`. `security-extended` is CodeQL's broadest supported
  security suite (`security-experimental` holds unsupported queries). Each
  database is built the way CodeQL supports best for the language: Java with a
  traced `javac` build against the dataset's resolved Maven classpath where
  `--bytecode` or `--suite-bytecode` provides one, otherwise `--build-mode none`;
  Go with CodeQL's autobuilder, offline, with the same Go settings as gosec;
  every other language with `--build-mode none`. Database creation, including
  the Java build, is part of CodeQL's measured scan time. A result counts when
  its rule carries the `security` tag; its CWEs come from the rule's
  `external/cwe/cwe-NNN` tags. Driven by `nyxbench/drivers/codeql_scan.py`.
* **Joern:** for each of C/C++, Java and PHP present in the suite,
  `joern-scan <root> --language <lang> --overwrite --depth 2 --names <every
  query for the language>`. By default joern-scan runs only the queries tagged
  `default`; naming them all adds the rest (for example `call-to-strcpy` and
  the use-after-free queries), and leaves out only the code-metrics queries
  (function length, nesting), which are not security checks. `--depth 2` is
  joern-scan's default inter-procedural call depth, written out so it is
  recorded. A deeper setting changed no finding in our checks (`--depth 4` on
  Juliet's CWE-134 cases and on OWASP Java gave exactly the same results) and,
  with Java library types on, made the OWASP Java scan run far longer, so the
  default stays. For C and C++, the frontend discovers system headers and
  receives the suite's support include directories. For Java, the suite's
  resolved Maven classpath is passed to the frontend (`--inference-jar-paths`), so
  library types such as `HttpServletRequest` resolve. Without it Joern's Java
  taint queries find nothing on OWASP Java (types unresolved); with it the
  cross-site-scripting query fires, at the cost of a scan that takes tens of
  minutes rather than one. Query database and Joern come from the
  same pinned release. Joern's queries carry no CWE; the published table in
  `nyxbench/adapters/deep.py` (`JOERN_QUERY_CWES`) maps each one. Driven by
  `nyxbench/drivers/joern_scan.py`.
* **Clang Static Analyzer:** `clang --analyze -Xanalyzer
  -analyzer-checker=core,cplusplus,deadcode,nullability,optin,security,unix
  --analyzer-output sarif` on every C and C++ file, in parallel, with the
  file's own directory and the dataset's support headers (Juliet's
  `testcasesupport/`) on the include path. That is every stable checker
  package that applies to Linux code, including the optional ones (the
  `optin.taint` taint checkers, `security.insecureAPI.*`). `alpha` (Clang's
  experimental checkers), `debug` and the macOS, Fuchsia and WebKit packages
  are left out, as is cross-translation-unit analysis, which Clang labels
  experimental. Dead-store, performance, portability and platform-convention
  checkers are kept in the raw output but not scored. A file that does not
  compile (Juliet's Windows-only cases) yields no findings and is listed in the
  raw output. Driven by `nyxbench/drivers/clang_sa.py`.
* **AppThreat Atom** runs `atom reachables` with its default source and sink
  tags on each applicable frontend, plus a query for the built-in `xss` tag
  on the same JavaScript and TypeScript graph. The defaults include CLI and
  driver inputs as well as web inputs. On C and C++, the benchmark builds
  with EDG and CDT fallback, supplies the suite's support headers, and runs
  `atom memory-safety --reuse-atom` on the reachability graph at the default
  confidence level. Java uses Atom's official JVM bundle and takes dependency
  jars from the prepared classpath. The driver disables Atom caches and
  project build tools. It gathers every reachability report chunk and records
  frontend diagnostics. Memory-safety findings use their reported CWE.
  Flow findings use explicit terminal security tags and the pinned mapping
  in `nyxbench/adapters/atom.py`. Generic inventory tags such as `file-io` and
  `framework-output` carry no scored finding. The general `code-execution`
  tag identifies a security finding, and it receives a class only when the
  reported API identifies an OS command or a source evaluator. Duplicate
  findings at the same path, line, and class count once.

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

* **Coverage:** each scanner is scored on the languages covered by its pinned
  checks. Other cases are `SKIP` and stay outside its rates. The site reports
  the number of cases covered. If a whole input prerequisite is unavailable,
  the run records why the scanner was omitted. An unavailable suite within a
  scanner's run is an error on its applicable cases.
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

* Go toolchain: two BenchProctor Go suites declare Go 1.27 and some Snyk
  VulnBench projects declare Go 1.25 or 1.27. gosec and CodeQL type-check
  through the Go toolchain on `PATH` and run offline, so they need Go 1.27 or
  newer to load those projects; with an older Go they score them as errors. The
  workflows use Go 1.27.5, as did the reference runs of those two datasets (the
  other reference runs, whose Go code loads with any recent Go, used Go 1.24).
  Third-party modules are not downloaded, so both engines analyse each
  project's own code without its dependencies' types; engines that parse Go
  themselves are unaffected.
* Directory scans: the harness scans each suite as one directory, the way people
  run these tools. Nyx's own corpus harness scans each case in isolation, so
  Nyx's numbers here can differ from the corpus's `RESULTS.md`.
* No CWE in Nyx output means Nyx cannot be scored by BenchProctor's official
  scorer; this harness's own class mapping is used for every scanner instead,
  so the comparison is like-for-like.
* Test suites are synthetic. Good results on them are necessary, not
  sufficient, for real-world quality.
* Nightly builds exist only for Nyx (built from source). The other scanners
  have no comparable nightly artifacts, so nightly results compare Nyx nightly
  against their latest stable releases and say so.
* "Strongest supported configuration" is judged from each project's own
  documentation at the pinned version. Commercial editions such as Semgrep
  Pro (Semgrep's cross-file engine) are out of scope; every engine here is
  run from its free release.
