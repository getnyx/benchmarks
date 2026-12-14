# Semgrep CE adapter

* Code: `nyxbench/adapters/semgrep_family.py` (`SemgrepAdapter`)
* Build: the `semgrep==1.189.0` wheel from PyPI, verified by SHA-256 and installed
  into a fresh virtualenv.
* Semgrep CE loads the pinned `semgrep/semgrep-rules` checkout under the Semgrep
  Rules License v1.0. For C and C++, it also loads `rules/c` from
  `0xdea/semgrep-rules` v2.0.0 (MIT) at commit
  `813911896cd6fc31f8fc0c812246bd2591245867`. The harness verifies the GitHub
  codeload ZIP by SHA-256. Published results contain rule IDs and pack pins.
* The benchmark scores C, C++, Go, Java, JavaScript, PHP, Python, Ruby, Rust,
  and TypeScript. The MIT pack provides 49 C++ security checks.
* Invocation: `semgrep scan --json --output F --jobs N --timeout 30
  --no-git-ignore --metrics=off --disable-version-check --config <rule dirs> <root>`.
* Security findings: `metadata.category == "security"`. Classes come from
  `metadata.cwe`.
