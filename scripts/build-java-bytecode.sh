#!/usr/bin/env bash
# Compile a Java dataset for bytecode scanners (SpotBugs + Find Security Bugs).
#
#   scripts/build-java-bytecode.sh DATASET_ROOT OUT_DIR
#
# Writes OUT_DIR/classes (compiled main sources) and OUT_DIR/classpath.txt (the
# dependency jars, colon-separated), which `nyxbench run --bytecode OUT_DIR`
# reads. The build runs on a copy, so the pinned dataset checkout stays clean,
# and it is not part of any scanner's measured scan time.
set -euo pipefail
src=$(cd "$1" && pwd)
out=$(mkdir -p "$2" && cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/build" && tar -C "$src" --exclude=.git -cf - . | tar -C "$work/build" -xf -
# OWASP Benchmark's Maven extension reports build times. Bytecode and the
# dependency classpath do not need it, so drop it from the temporary copy.
extensions="$work/build/.mvn/extensions.xml"
if [[ -f "$extensions" ]]; then
  python3 -I - "$extensions" <<'PY'
import sys
import xml.etree.ElementTree as ET

path = sys.argv[1]
tree = ET.parse(path)
root = tree.getroot()
for extension in root.findall("{*}extension"):
    if (extension.findtext("{*}groupId"), extension.findtext("{*}artifactId")) == (
        "co.leantechniques", "maven-buildtime-extension"
    ):
        root.remove(extension)
        tree.write(path, encoding="utf-8", xml_declaration=True)
        break
PY
fi
# Spotless needs a git checkout and only formats code; it is skipped.
mvn -q -B -e -f "$work/build/pom.xml" -DskipTests -Dspotless.skip=true -Dspotless.apply.skip=true \
  compile dependency:build-classpath -Dmdep.outputFile="$work/cp.txt"
rm -rf "$out/classes"
cp -r "$work/build/target/classes" "$out/classes"
cp "$work/cp.txt" "$out/classpath.txt"
echo "classes: $(find "$out/classes" -name '*.class' | wc -l), dependency jars: $(tr ':' '\n' < "$out/classpath.txt" | grep -c .)"
