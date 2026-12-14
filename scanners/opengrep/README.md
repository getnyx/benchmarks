# OpenGrep adapter

* Code: `nyxbench/adapters/semgrep_family.py` (`OpenGrepAdapter`)
* Build: the official `v2.1.0` release binary `opengrep_linux_x86`, verified by
  SHA-256.
* OpenGrep loads the pinned `opengrep/opengrep-rules` checkout (LGPL-2.1 with
  Commons Clause). For C and C++, it also loads `rules/c` from
  `0xdea/semgrep-rules` v2.0.0 (MIT) at commit
  `813911896cd6fc31f8fc0c812246bd2591245867`. The harness verifies the GitHub
  codeload ZIP by SHA-256. Published results contain rule IDs and pack pins.
* The benchmark scores C, C++, Go, Java, JavaScript, PHP, Python, Ruby, Rust,
  and TypeScript. The MIT pack provides 49 C++ security checks.
* Invocation: `opengrep scan --json --output F --jobs N --timeout 30
  --no-git-ignore --taint-intrafile --enable-interfile --interfile-depth=-1
  --config <rule dirs> <root>`. The last three flags turn on OpenGrep's
  inter-procedural and inter-file taint analysis with no depth limit, its
  strongest documented mode. OpenGrep has no `--metrics` flag.
* Security findings: `metadata.category == "security"`. Classes come from
  `metadata.cwe`.
