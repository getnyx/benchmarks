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
# OWASP Benchmark declares its build-time reporting extension in both files.
# Remove only those declarations from the temporary copy.
python3 -I - "$work/build" <<'PY'
import sys
from pathlib import Path
from xml.dom import Node, minidom


def children(parent, name):
    return (node for node in parent.childNodes if node.nodeType == Node.ELEMENT_NODE
            and node.localName == name and node.namespaceURI == parent.namespaceURI)


def text(parent, name):
    element = next(children(parent, name), None)
    if element is None:
        return ""
    return "".join(node.data for node in element.childNodes
                   if node.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE)).strip()


build = Path(sys.argv[1])
coordinate = ("co.leantechniques", "maven-buildtime-extension")
for path, sections in ((build / ".mvn/extensions.xml", ()), (build / "pom.xml", ("build", "extensions"))):
    if not path.is_file():
        continue
    with minidom.parse(str(path)) as doc:
        parents = [doc.documentElement]
        for section in sections:
            parents = [child for parent in parents for child in children(parent, section)]
        matches = [extension for parent in parents for extension in children(parent, "extension")
                   if (text(extension, "groupId"), text(extension, "artifactId")) == coordinate]
        if matches:
            for extension in matches:
                extension.parentNode.removeChild(extension)
            path.write_bytes(doc.toxml(encoding="utf-8"))
PY
# Spotless needs a git checkout and only formats code; it is skipped.
maven_args=(
  -q -B -e --strict-checksums -f "$work/build/pom.xml"
  -Daether.connector.http.retryHandler.count=1 -Daether.connector.http.retryHandler.intervalMax=5000
  -Daether.transport.http.retryHandler.count=1 -Daether.transport.http.retryHandler.intervalMax=5000
  -DskipTests -Dspotless.skip=true -Dspotless.apply.skip=true
  compile dependency:build-classpath -Dmdep.outputFile="$work/cp.txt"
)
if ! mvn "${maven_args[@]}" 2>&1 | tee "$work/maven.log"; then
  if ! grep -Eiq 'https://(repo\.maven\.apache\.org|repo1\.maven\.org)/maven2.*((HTTP status|status code):?[[:space:]]*429([^0-9]|$)|429[[:space:]]+Too Many Requests)' "$work/maven.log"; then
    exit 1
  fi

  # https://docs.cloud.google.com/docs/buildpacks/java#google_cloud_hosted_maven_central_mirror
  echo "Maven Central returned HTTP 429. Retrying once through Google's Maven Central mirror." >&2
  cat > "$work/mirror-settings.xml" <<'XML'
<settings>
  <mirrors>
    <mirror>
      <id>google-maven-central</id>
      <url>https://maven-central.storage-download.googleapis.com/maven2/</url>
      <mirrorOf>central</mirrorOf>
    </mirror>
  </mirrors>
</settings>
XML
  mvn --settings "$work/mirror-settings.xml" "${maven_args[@]}"
fi
if [[ ! -d "$work/build/target/classes" || ! -f "$work/cp.txt" ]]; then
  echo "Java build did not produce both classes and a dependency classpath." >&2
  exit 1
fi
rm -rf "$out/classes"
rm -f "$out/classpath.txt"
cp -r "$work/build/target/classes" "$out/classes"
cp "$work/cp.txt" "$out/classpath.txt.tmp"
mv "$out/classpath.txt.tmp" "$out/classpath.txt"
echo "classes: $(find "$out/classes" -name '*.class' | wc -l), dependency jars: $(tr ':' '\n' < "$out/classpath.txt" | grep -c .)"
