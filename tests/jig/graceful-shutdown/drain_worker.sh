#!/usr/bin/env bash
# Scale the worker role group from 2 to 1 while a query has tasks on both workers. The removed
# worker, trino-worker-default-1, has to log the shutdown request its preStop hook sends, and the
# query has to finish with the right result.
#
#   drain_worker.sh <namespace>
set -euo pipefail

NAMESPACE="${1:?usage: drain_worker.sh <namespace>}"
REMOVED_POD=trino-worker-default-1
COORDINATOR_POD=trino-coordinator-default-0
ENDPOINT="http://localhost:8080"
# Long enough to still run when the worker is asked to shut down: one split per worker, each
# generating tens of millions of rows.
QUERY="SELECT count(*) FROM tpch.sf10.lineitem"
EXPECTED=59986052
SHUTDOWN_LINE="Shutdown requested"
DEADLINE=$((SECONDS + 12 * 60))

exec_curl() {
  kubectl exec -n "$NAMESPACE" "$COORDINATOR_POD" -c trino -- \
    curl -sSf --max-time 10 "$@"
}

shutdown_logged() {
  local log
  log=$(kubectl logs -n "$NAMESPACE" "$REMOVED_POD" -c trino 2> /dev/null || true)
  [[ "$log" == *"$SHUTDOWN_LINE"* ]]
}

# Reads the query's state from `response`, fails on an error, and keeps the first value it returns.
result=""
check_page() {
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino failed '$QUERY': $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi
  local data
  data=$(echo "$response" | jq -r '.data[0][0] // empty')
  if [ -n "$data" ] && [ -z "$result" ]; then
    result="$data"
  fi
  next=$(echo "$response" | jq -r '.nextUri // empty')
}

response=$(exec_curl -X POST -H "X-Trino-User: admin" --data "$QUERY" "$ENDPOINT/v1/statement")
check_page

# Wait until splits run, so both workers have tasks of the query when one of them is removed.
until [ -z "$next" ] \
  || [ "$(echo "$response" | jq -r '.stats.runningSplits // 0')" -gt 0 ]; do
  if [ "$SECONDS" -gt "$DEADLINE" ]; then
    echo "[FAIL] '$QUERY' never started running splits"
    exit 1
  fi
  response=$(exec_curl "$next")
  check_page
done
if [ -z "$next" ]; then
  echo "[FAIL] '$QUERY' finished before a worker could be removed, so the drain was not tested"
  exit 1
fi
echo "[INFO] '$QUERY' runs splits: $(echo "$response" | jq -c '.stats | {state, runningSplits, completedSplits, totalSplits}')"

kubectl patch trinocluster trino -n "$NAMESPACE" --type merge \
  -p '{"spec":{"workers":{"roleGroups":{"default":{"replicas":1}}}}}'
echo "[INFO] scaled the worker role group to 1 replica"

seen_shutdown=false
while [ -n "$next" ]; do
  if [ "$SECONDS" -gt "$DEADLINE" ]; then
    echo "[FAIL] '$QUERY' did not finish in time"
    exit 1
  fi
  if [ "$seen_shutdown" = false ] && shutdown_logged; then
    seen_shutdown=true
    echo "[INFO] $REMOVED_POD logged '$SHUTDOWN_LINE' while the query was running"
  fi
  response=$(exec_curl "$next")
  check_page
done

if [ "$result" != "$EXPECTED" ]; then
  echo "[FAIL] '$QUERY' returned '$result', expected $EXPECTED"
  exit 1
fi
echo "[OK] '$QUERY' returned $result while $REMOVED_POD was drained"

# The worker leaves only after its tasks are done and the grace period has passed, so the log is
# still readable after the query finished.
until [ "$seen_shutdown" = true ]; do
  if shutdown_logged; then
    seen_shutdown=true
  elif ! kubectl get pod -n "$NAMESPACE" "$REMOVED_POD" > /dev/null 2>&1; then
    echo "[FAIL] $REMOVED_POD is gone without having logged '$SHUTDOWN_LINE'"
    exit 1
  elif [ "$SECONDS" -gt "$DEADLINE" ]; then
    echo "[FAIL] $REMOVED_POD never logged '$SHUTDOWN_LINE'"
    exit 1
  else
    sleep 2
  fi
done
echo "[OK] $REMOVED_POD logged '$SHUTDOWN_LINE'"
