# Joern adapter

* Code: `nyxbench/adapters/deep.py` (`JoernAdapter`), driven by
  `nyxbench/drivers/joern_scan.py`.
* Build: the official `v4.0.705` release `joern-cli-linux-x86_64.zip`, and the
  query database released with it (`querydb.zip`), both verified by SHA-256.
  The query database is installed into the Joern tree before the scan.
* Rules: joern-scan's queries for C/C++, Java and PHP. Languages scored: C,
  C++, Java and PHP (Joern ships no queries for the other dataset languages).
* Invocation, once per language present in the suite: `joern-scan <root>
  --language <c|java|php> --overwrite --depth 2 --names <every query for the
  language except code metrics>`, with a 10 GB heap. For Java, when `--bytecode`
  gives the dataset's resolved classpath, `--frontend-args
  --inference-jar-paths <jars>` so library types resolve. `--depth 2` is the
  default; `--depth 4` changed no finding in our checks (see METHODOLOGY.md).
* Security findings: every query result. Joern's queries carry no CWE; classes
  come from the published table `JOERN_QUERY_CWES` in the adapter.
