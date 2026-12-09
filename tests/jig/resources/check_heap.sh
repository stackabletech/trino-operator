#!/usr/bin/env bash
# Ask the JVM what heap it is running with, rather than trusting the operator's arithmetic.
#
# heap-assert.yaml checks that the operator *wrote* -Xmx into jvm.config. That is the operator
# confirming its own opinion: a jvm.config the container never reads, or a limit the kubelet
# refuses, both leave that assertion passing. This is the independent observation, read off the
# jmx_prometheus_javaagent Trino already runs on :8081.
#
# Runs on the host, not in the pod: only the HTTP fetch has to happen inside the cluster, so there
# is nothing to copy in.
set -euo pipefail
export LC_ALL=C

NAMESPACE="$1"

# pod:expected_heap_mib pairs, passed in by the scenario from `consts.rolegroups` rather than
# repeated here, so the assertions and this script read the same numbers.
TARGETS=("${@:2}")
if [ ${#TARGETS[@]} -eq 0 ]; then
  echo "[FAIL] no targets given, expected pod:heap_mib pairs after the namespace"
  exit 1
fi

for target in "${TARGETS[@]}"; do
  pod="${target%%:*}"
  expected_mib="${target##*:}"

  metrics=$(kubectl exec -n "$NAMESPACE" "$pod" -c trino -- \
    curl -sf --max-time 10 localhost:8081/metrics)

  actual=$(echo "$metrics" | awk '/^jvm_memory_max_bytes\{area="heap"\}/ { print $2 }')
  if [ -z "$actual" ]; then
    echo "[FAIL] $pod: the exporter served no jvm_memory_max_bytes{area=\"heap\"}"
    exit 1
  fi

  # Reported alongside the heap because it is not the same for every rolegroup, and finding that out
  # is what forced the tolerance below to be 5% rather than 1%. The JVM picks its collector by
  # machine class: the coordinator's 2-cpu limit gets G1, and a worker limited to 600m sees one
  # processor and gets SerialGC. Nothing in Trino's jvm.config selects a collector, though it does
  # tune G1 (-XX:G1HeapRegionSize=32M), so on the workers those flags do nothing.
  collector=$(echo "$metrics" \
    | awk -F'"' '/^jvm_gc_collection_seconds_count\{gc=/ { print $2 }' \
    | paste -sd, -)

  # G1 rounds max heap *up* to a region boundary, so it reports ~0.6% high. Serial and Parallel
  # report the sum of eden + one survivor + tenured, which is ~3.3% *low* because the second
  # survivor space is not counted. 5% covers both with room; the two values this case has to tell
  # apart differ by 33%.
  if ! echo "$actual $expected_mib" | awk '{
        expected = $2 * 1048576
        ratio = $1 / expected
        exit !(ratio >= 0.95 && ratio <= 1.05)
      }'; then
    actual_mib=$(echo "$actual" | awk '{ printf "%.0f", $1 / 1048576 }')
    echo "[FAIL] $pod: expected ~${expected_mib}MiB of heap, the JVM reports ${actual_mib}MiB"
    exit 1
  fi

  echo "[OK] $pod: ~${expected_mib}MiB of heap, collected by [${collector}]"
done

echo "All heap settings match what the operator computed."
