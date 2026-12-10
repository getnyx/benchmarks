# CodeQL adapter

* Code: `nyxbench/adapters/deep.py` (`CodeQLAdapter`), driven by
  `nyxbench/drivers/codeql_scan.py`.
* Build: the official CodeQL bundle `codeql-bundle-v2.27.6`
  (`codeql-bundle-linux64.tar.gz`, from `github/codeql-action` releases),
  verified by SHA-256. The bundle carries the CLI and the standard query packs.
* Rules: each language's `codeql/<lang>-queries` pack, `security-extended`
  suite, the widest security suite GitHub ships (`security-and-quality` adds
  only code-quality queries). Languages scored: C, C++, C#, Go, Java,
  JavaScript, TypeScript, Python, Ruby and Rust.
* Invocation, per language present in the suite:
  * `codeql database create <db> --language <lang> --source-root <root>
    --overwrite --threads N`, with `--build-mode=none` for every language
    except these two:
    * Java, when `--bytecode` gives the dataset's resolved classpath: a traced
      build, `--command "javac -nowarn -proc:none -encoding UTF-8 -cp <classpath>
      -d <tmp> @<sources>"`, so types resolve as in a real build.
    * Go: autobuild with `GOFLAGS=-mod=mod GOPROXY=off`, so nothing is
      downloaded.
  * `codeql database analyze <db>
    codeql/<lang>-queries:codeql-suites/<lang>-security-extended.qls
    --format=sarif-latest --output F --threads N`.
* Security findings: results whose rule carries the `security` tag. Classes come
  from the rule's `external/cwe/cwe-NNN` tags.
* Not run on Juliet (`juliet-c-cpp`): CodeQL's terms allow analysis only of code
  under an OSI-approved licence, and Juliet is public domain / CC0, which is not
  one. The run records this in `excluded_scanners` and the site shows it as
  "n/a", not as a score of zero.
