# OpenGrep adapter

* Code: `nyxbench/adapters/semgrep_family.py` (`OpenGrepAdapter`)
* Build: the official `v2.1.0` release binary `opengrep_linux_x86`, verified by
  SHA-256.
* Rules: `opengrep/opengrep-rules` at a pinned commit (LGPL-2.1 with Commons
  Clause). Fetched at run time, never redistributed.
* The benchmark scores C, Go, Java, JavaScript, PHP, Python, Ruby, Rust and
  TypeScript. The pinned rule checkout has no C++ rules.
* Invocation: `opengrep scan --json --output F --jobs N --timeout 30
  --no-git-ignore --taint-intrafile --enable-interfile --interfile-depth=-1
  --config <rule dirs> <root>`. The last three flags turn on OpenGrep's
  inter-procedural and inter-file taint analysis with no depth limit, its
  strongest documented mode. OpenGrep has no `--metrics` flag.
* Security findings: `metadata.category == "security"`. Classes come from
  `metadata.cwe`.
