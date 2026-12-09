#!/usr/bin/env bash
# Ask Trino how many workers have joined, by running a query.
#
# `readyReplicas: 1` on the worker StatefulSet says a pod passed its readiness probe. It does not say
# the worker registered with the coordinator, and it does not say the coordinator can plan and
# execute anything, which is the whole claim "the cluster is back after a restart" is making. This
# is the independent observation: a real query, answered by the cluster's own view of itself.
#
#   check_workers.sh <namespace> <expected workers> none|tls|tls_auth
#
# Runs on the host; only the HTTP call happens inside the pod.
#
# Lives at the root of the test directory because several cases want it. Callers reach it as
# `{{ test_dir }}/check_workers.sh`, which works from any case's working directory.
set -euo pipefail

NAMESPACE="$1"
EXPECTED_WORKERS="$2"
# How a client reaches this coordinator, matching the CR: `none` only where the case turns server TLS
# off, `tls` for every other cluster, because server TLS is on by default, and `tls_auth` where the
# cluster also authenticates clients. Required, so a caller has to say which one its CR asks for.
# `--insecure` is right here and only here: the call is made from inside the coordinator's own pod
# to itself, so there is no transport to authenticate: `tls/check_tls.py` is what tests whether the
# certificate is trusted.
MODE="${3:?usage: check_workers.sh <namespace> <expected workers> none|tls|tls_auth}"
case "$MODE" in
  none)     ENDPOINT="http://localhost:8080"  ; CURL_AUTH=() ;;
  tls)      ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure) ;;
  tls_auth) ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure -u admin:admin) ;;
  *) echo "[FAIL] unknown client_security mode '$MODE'"; exit 1 ;;
esac

# Derived rather than passed: every case here has exactly one coordinator rolegroup, and the
# rolegroup's name is the only thing that differs between them.
COORDINATOR=$(kubectl get pods -n "$NAMESPACE" \
  -l app.kubernetes.io/component=coordinator -o name | head -1)
if [ -z "$COORDINATOR" ]; then
  echo "[FAIL] no coordinator pod in $NAMESPACE"
  exit 1
fi

QUERY="SELECT count(*) FROM system.runtime.nodes WHERE coordinator = false AND state = 'active'"

exec_curl() {
  kubectl exec -n "$NAMESPACE" "$COORDINATOR" -c trino -- \
    curl -sf --max-time 10 "${CURL_AUTH[@]}" "$@"
}

response=$(exec_curl -X POST -H "X-Trino-User: admin" --data "$QUERY" "$ENDPOINT/v1/statement")

# Trino answers with a chain of pages: follow nextUri until one carries `data`, or the query fails.
# Bounded rather than `while true` so a stuck query fails the test instead of hanging to the task
# deadline.
for _ in $(seq 1 30); do
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino rejected the query: $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi

  data=$(echo "$response" | jq -r '.data[0][0] // empty')
  if [ -n "$data" ]; then
    if [ "$data" -eq "$EXPECTED_WORKERS" ]; then
      echo "[OK] $data of $EXPECTED_WORKERS worker(s) registered with the coordinator"
      exit 0
    fi
    echo "[FAIL] expected $EXPECTED_WORKERS active worker(s), Trino reports $data"
    exit 1
  fi

  next=$(echo "$response" | jq -r '.nextUri // empty')
  if [ -z "$next" ]; then
    echo "[FAIL] the query finished without returning a row"
    echo "$response"
    exit 1
  fi
  response=$(exec_curl "$next")
done

echo "[FAIL] the query never produced a result"
exit 1
