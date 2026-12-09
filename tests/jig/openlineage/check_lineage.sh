#!/bin/sh
# Runs inside the receiver. Passes once one stored body is the CTAS's COMPLETE event, with
# `tpch.tiny.nation` as its input, `nation_copy` as its output and a job name from `jobNameFormat`.
# The table name alone is not enough: the COMPLETE event of the `DROP TABLE` before the CTAS names
# it in its SQL.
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
