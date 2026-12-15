#!/usr/bin/env bash
# Count the workers registered with the coordinator by running a query. A ready worker pod has not
# necessarily registered yet.
#
#   check_workers.sh <namespace> <expected workers> none|tls|tls_auth [<pod> <base url>]
# `tls_auth` logs in as admin/admin, so a case using it needs that user in its password Secret.
# By default the query goes from the coordinator's pod to localhost. `<pod>` and `<base url>` send it
# from another pod to another address instead.
set -euo pipefail

USAGE="usage: check_workers.sh <namespace> <expected workers> none|tls|tls_auth [<pod> <base url>]"
NAMESPACE="$1"
EXPECTED_WORKERS="$2"
# `--insecure`, because localhost and node IPs are not names the certificate carries.
MODE="${3:?$USAGE}"
case "$MODE" in
  none)     ENDPOINT="http://localhost:8080"  ; CURL_AUTH=() ;;
  tls)      ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure) ;;
  tls_auth) ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure -u admin:admin) ;;
  *) echo "[FAIL] unknown client_security mode '$MODE'"; exit 1 ;;
esac

if [ $# -eq 5 ]; then
  FROM_POD="pod/$4"
  ENDPOINT="$5"
elif [ $# -eq 3 ]; then
  FROM_POD=$(kubectl get pods -n "$NAMESPACE" \
    -l app.kubernetes.io/component=coordinator -o name | head -1)
  if [ -z "$FROM_POD" ]; then
    echo "[FAIL] no coordinator pod in $NAMESPACE"
    exit 1
  fi
else
  echo "$USAGE"
  exit 1
fi

QUERY="SELECT count(*) FROM system.runtime.nodes WHERE coordinator = false AND state = 'active'"

exec_curl() {
  kubectl exec -n "$NAMESPACE" "$FROM_POD" -c trino -- \
    curl -sSf --max-time 10 "${CURL_AUTH[@]}" "$@"
}

response=$(exec_curl -X POST -H "X-Trino-User: admin" --data "$QUERY" "$ENDPOINT/v1/statement")

# Follow nextUri until a page carries `data`. Bounded, so a stuck query fails instead of hanging.
for _ in $(seq 1 30); do
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino rejected the query: $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi

  data=$(echo "$response" | jq -r '.data[0][0] // empty')
  if [ -n "$data" ]; then
    if [ "$data" -eq "$EXPECTED_WORKERS" ]; then
      echo "[OK] $data of $EXPECTED_WORKERS worker(s) registered, asked $ENDPOINT from $FROM_POD"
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
