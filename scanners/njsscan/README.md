# njsscan adapter

* Code: `nyxbench/adapters/extra.py` (`NjsscanAdapter`)
* Build: the `njsscan==1.0.2` wheel from PyPI with pinned dependencies (including
  the Semgrep engine it calls), verified by SHA-256 and installed into a fresh
  virtualenv.
* Rules: built in. Languages scored: JavaScript and TypeScript.
* Invocation: `njsscan --json -o F <root>`.
* Security findings: every finding. Classes come from `metadata.cwe`.
