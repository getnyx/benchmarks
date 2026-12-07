# Sighthound adapter

* Code: `nyxbench/adapters/extra.py` (`SighthoundAdapter`)
* Build: `cargo install --locked` from `Corgea/Sighthound` at the pinned commit
  of tag `1.0` (reports version 0.1.1). The SHA-256 of the built binary is
  recorded in every result.
* Rules: built in.
* Languages scored: Python, JavaScript, TypeScript, Java, Go, C#, Ruby, PHP.
* Invocation: `sighthound <root> -o json --include-test-fixtures
  --skip-minified false --threads N`. Both switches turn off default skips, so
  every staged file is read.
* Security findings: every finding. Classes come from `cwe_id`.
