# SpotBugs + Find Security Bugs adapter

* Code: `nyxbench/adapters/extra.py` (`FindSecBugsAdapter`)
* Build: the official SpotBugs 4.10.5 release tarball and the Find Security Bugs
  1.14.0 plugin jar from Maven Central, both verified by SHA-256.
* Rules: the plugin's detectors.
* Languages scored: Java. SpotBugs reads bytecode, so the dataset is compiled
  first by `scripts/build-java-bytecode.sh` (Maven compile, tests skipped). The
  build is not timed. Without `--bytecode` the harness leaves the scanner out
  and says so.
* Invocation: `spotbugs -textui -quiet -effort:max -low -pluginList <plugin>
  -auxclasspath <cp> -sourcepath <root> -xml:withMessages=F <classes>`.
* Security findings: bug instances in category `SECURITY`. Classes come from
  `cweid`. SpotBugs' other checks stay in the raw output.
