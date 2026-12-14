# Semgrep CE adapter

* Code: `nyxbench/adapters/semgrep_family.py` (`SemgrepAdapter`)
* Build: the `semgrep==1.189.0` wheel from PyPI, verified by SHA-256 and installed
  into a fresh virtualenv.
* Rules: `semgrep/semgrep-rules` at a pinned commit, under the Semgrep Rules
  License v1.0. Fetched at run time and never redistributed; published results
  contain rule ids only. The Semgrep Registry is not used because its packs cannot
  be pinned (see METHODOLOGY.md).
* The benchmark scores C, Go, Java, JavaScript, PHP, Python, Ruby, Rust and
  TypeScript. The pinned rule checkout has no C++ rules.
* Invocation: `semgrep scan --json --output F --jobs N --timeout 30
  --no-git-ignore --metrics=off --disable-version-check --config <rule dirs> <root>`.
* Security findings: `metadata.category == "security"`. Classes come from
  `metadata.cwe`.
* These results describe Semgrep CE with public rules, not Semgrep's commercial
  products.
