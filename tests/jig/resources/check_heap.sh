#!/usr/bin/env bash
#   check_heap.sh <namespace> <pod>:<expected heap MiB>...
#
# Reads the heap the JVM actually runs with, which catches a limit the kubelet refused or a
# jvm.config the container never read. It cannot catch a missing -Xmx, because Trino's
# `-XX:MaxRAMPercentage=80` yields the same heap; heap-assert.yaml covers that.
set -euo pipefail
export LC_ALL=C

NAMESPACE="$1"
TARGETS=("${@:2}")
if [ ${#TARGETS[@]} -eq 0 ]; then
  echo "[FAIL] no targets given, expected pod:heap_mib pairs after the namespace"
  exit 1
fi

for target in "${TARGETS[@]}"; do
  pod="${target%%:*}"
  expected_mib="${target##*:}"

  metrics=$(kubectl exec -n "$NAMESPACE" "$pod" -c trino -- \
    curl -sSf --max-time 10 localhost:8081/metrics)

  actual=$(echo "$metrics" | awk '/^jvm_memory_max_bytes\{area="heap"\}/ { print $2 }')
  if [ -z "$actual" ]; then
    echo "[FAIL] $pod: the exporter served no jvm_memory_max_bytes{area=\"heap\"}"
    exit 1
  fi

  collector=$(echo "$metrics" \
    | awk -F'"' '/^jvm_gc_collection_seconds_count\{gc=/ { print $2 }' \
    | paste -sd, -)

  # The reported max heap depends on the collector the JVM picks by CPU count: G1 reports about 0.6%
  # high, Serial about 3.3% low. 5% covers both, and the closest expected values differ by 25%.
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
