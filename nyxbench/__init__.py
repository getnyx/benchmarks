"""nyxbench: a small, dependency-free SAST benchmark harness.

The harness runs scanners against datasets with labelled ground truth, normalizes
their output into one finding shape, scores the findings against the ground truth
and writes a self-describing result bundle. Everything it uses is in the Python
standard library so a run can be reproduced on any machine with Python 3.11+.
"""

HARNESS_VERSION = "0.2.0"
BUNDLE_SCHEMA_VERSION = "1"
