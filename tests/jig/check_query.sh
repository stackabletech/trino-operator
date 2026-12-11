#!/usr/bin/env bash
# Run a query whose result is one value through the coordinator's client endpoint, and compare the
# value with the expected one. A query that reads a table runs on the workers, so this checks the
# coordinator-to-worker path, which a query against system tables alone does not.
#
#   check_query.sh <namespace> none|tls|tls_auth <expected value> <query>
set -euo pipefail

USAGE="usage: check_query.sh <namespace> none|tls|tls_auth <expected value> <query>"
NAMESPACE="${1:?$USAGE}"
MODE="${2:?$USAGE}"
EXPECTED="${3:?$USAGE}"
QUERY="${4:?$USAGE}"
# `--insecure`, because localhost is not a name the certificate carries.
case "$MODE" in
  none)     ENDPOINT="http://localhost:8080"  ; CURL_AUTH=() ;;
  tls)      ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure) ;;
  tls_auth) ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure -u admin:admin) ;;
  *) echo "[FAIL] unknown client_security mode '$MODE'"; exit 1 ;;
esac

FROM_POD=$(kubectl get pods -n "$NAMESPACE" \
  -l app.kubernetes.io/component=coordinator -o name | head -1)
if [ -z "$FROM_POD" ]; then
  echo "[FAIL] no coordinator pod in $NAMESPACE"
  exit 1
fi

exec_curl() {
  kubectl exec -n "$NAMESPACE" "$FROM_POD" -c trino -- \
    curl -sSf --max-time 10 "${CURL_AUTH[@]}" "$@"
}

response=$(exec_curl -X POST -H "X-Trino-User: admin" --data "$QUERY" "$ENDPOINT/v1/statement")

# Follow nextUri until a page carries `data`. Bounded, so a stuck query fails instead of hanging.
for _ in $(seq 1 120); do
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino rejected '$QUERY': $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi

  data=$(echo "$response" | jq -r '.data[0][0] // empty')
  if [ -n "$data" ]; then
    if [ "$data" = "$EXPECTED" ]; then
      echo "[OK] '$QUERY' returned $data over $ENDPOINT"
      exit 0
    fi
    echo "[FAIL] '$QUERY' returned $data, expected $EXPECTED"
    exit 1
  fi

  next=$(echo "$response" | jq -r '.nextUri // empty')
  if [ -z "$next" ]; then
    echo "[FAIL] '$QUERY' finished without returning a row"
    echo "$response"
    exit 1
  fi
  response=$(exec_curl "$next")
done

echo "[FAIL] '$QUERY' never produced a result"
exit 1
