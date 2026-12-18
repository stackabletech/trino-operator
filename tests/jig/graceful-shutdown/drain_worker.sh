#!/usr/bin/env bash
# Scale the worker role group from 2 to 1 while a query has a running task on the worker that goes
# away, trino-worker-default-1. That worker has to log the shutdown request its preStop hook sends
# while the query still runs, and the query has to finish with the right result.
#
#   drain_worker.sh <namespace> none|tls
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../trino_client.sh"

USAGE="usage: drain_worker.sh <namespace> none|tls"
trino_client_init "${1:?$USAGE}" "${2:?$USAGE}"
REMOVED_POD=trino-worker-default-1
# Long enough to still run when the worker is asked to shut down: one split per worker, each
# generating tens of millions of rows.
QUERY="SELECT count(*) FROM tpch.sf10.lineitem"
EXPECTED=59986052
SHUTDOWN_LINE="Shutdown requested"
DEADLINE=$((SECONDS + 12 * 60))

shutdown_logged() {
  local log
  log=$(kubectl logs -n "$NAMESPACE" "$REMOVED_POD" -c trino 2> /dev/null || true)
  [[ "$log" == *"$SHUTDOWN_LINE"* ]]
}

# Number of the query's tasks in state RUNNING on the removed worker. A task's `self` URI starts with
# the address its worker announces, which carries the Pod name.
running_tasks_on_removed_pod() {
  trino_curl -H "X-Trino-User: admin" "$ENDPOINT/v1/query/$QUERY_ID" \
    | jq --arg host "$REMOVED_POD." \
      '[.. | objects | .taskStatus? // empty
        | select(.state == "RUNNING" and (.self | contains($host)))] | length'
}

trino_submit "$QUERY"
QUERY_ID=$(echo "$TRINO_RESPONSE" | jq -r '.id')

# Wait until the removed worker runs a task of the query, so the drain has something to wait for.
# A failed lookup is retried: Trino answers 410 Gone for a query it has not dispatched yet, which it
# does only once the client polls nextUri. The last failure is kept, so a lookup that never succeeds
# is named when the deadline passes rather than hidden behind it.
LOOKUP_ERR=$(mktemp)
trap 'rm -f "$LOOKUP_ERR"' EXIT
lookup_error=""
while [ -n "$TRINO_NEXT" ]; do
  if running=$(running_tasks_on_removed_pod 2> "$LOOKUP_ERR"); then
    lookup_error=""
    if [ "$running" -gt 0 ]; then
      break
    fi
  else
    lookup_error=$(cat "$LOOKUP_ERR")
  fi
  if [ "$SECONDS" -gt "$DEADLINE" ]; then
    echo "[FAIL] '$QUERY' never ran a task on $REMOVED_POD"
    if [ -n "$lookup_error" ]; then
      echo "[FAIL] the last lookup of its tasks on $FROM_POD failed: $lookup_error"
    fi
    exit 1
  fi
  trino_next_page
done
if [ -z "$TRINO_NEXT" ]; then
  echo "[FAIL] '$QUERY' finished before a task ran on $REMOVED_POD, so the drain was not tested"
  exit 1
fi
echo "[INFO] '$QUERY' ($QUERY_ID) runs a task on $REMOVED_POD"

kubectl patch trinocluster trino -n "$NAMESPACE" --type merge \
  -p '{"spec":{"workers":{"roleGroups":{"default":{"replicas":1}}}}}'
echo "[INFO] scaled the worker role group to 1 replica"

seen_shutdown=false
while [ -n "$TRINO_NEXT" ]; do
  if [ "$SECONDS" -gt "$DEADLINE" ]; then
    echo "[FAIL] '$QUERY' did not finish in time"
    exit 1
  fi
  if [ "$seen_shutdown" = false ] && shutdown_logged; then
    seen_shutdown=true
    echo "[INFO] $REMOVED_POD logged '$SHUTDOWN_LINE' while the query was running"
  fi
  trino_next_page
done

if [ "$seen_shutdown" = false ]; then
  echo "[FAIL] '$QUERY' finished before $REMOVED_POD logged '$SHUTDOWN_LINE', so the drain was not tested"
  exit 1
fi
result=$(trino_first_value)
if [ "$result" != "$EXPECTED" ]; then
  echo "[FAIL] '$QUERY' returned '$result', expected $EXPECTED"
  exit 1
fi
echo "[OK] '$QUERY' returned $result while $REMOVED_POD was drained"
