#!/bin/sh
# Matches inputs and outputs rather than the table name, because the `DROP TABLE` before the CTAS
# also names it.
#
# The receiver has no jq, so the patterns rely on the key order of the compact JSON Trino writes.
set -u
ns='"namespace":"trino://trino-coordinator:8443"'
for f in /tmp/lineage/*; do
  [ -f "$f" ] || continue
  grep -qF '"eventType":"COMPLETE"' "$f" &&
    grep -qF '"job":{"namespace":"default","name":"trino-' "$f" &&
    grep -qF "\"inputs\":[{$ns,\"name\":\"tpch.tiny.nation\"" "$f" &&
    grep -qF "\"outputs\":[{$ns,\"name\":\"blackhole.lineage_test.nation_copy\"" "$f" &&
    exit 0
done
echo "no COMPLETE event for the CTAS among $(find /tmp/lineage -type f 2>/dev/null | wc -l) stored request bodies" >&2
exit 1
