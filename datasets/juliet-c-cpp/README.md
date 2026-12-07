# Juliet Test Suite for C/C++

* Upstream: NIST SARD Juliet Test Suite for C/C++ v1.3. NIST's download is a zip
  with no commit to pin, so the harness fetches the
  `arichardson/juliet-test-suite-c` mirror at a pinned commit. Public domain in
  the US, CC0-1.0 elsewhere.
* Weakness folders (16, one suite each): CWE-23 and CWE-36 path traversal,
  CWE-78 command injection, CWE-121 stack and CWE-122 heap buffer overflow,
  CWE-126 over-read, CWE-134 format string, CWE-190 integer overflow, CWE-327
  weak cipher, CWE-328 weak hash, CWE-338 weak randomness, CWE-401 memory leak,
  CWE-415 double free, CWE-416 use after free, CWE-457 uninitialized variable,
  CWE-476 NULL dereference. Other Juliet folders target weaknesses none of the
  scanners here claim to find.
* Cases: 66518. Every Juliet test case gives two: its flawed part (`#ifndef
  OMITBAD`) as a vulnerable case and its fixed parts (`#ifndef OMITGOOD`) as one
  safe case. Multi-file test cases (`_01a.c` to `_01e.c`) are one test case.
* Scoring: by function region and file mode. A finding decides a case only when
  it falls inside that case's lines, and any security finding counts, because
  scanners name memory-safety bugs with different CWEs. The `INCLUDEMAIN` test
  driver is not scored.
