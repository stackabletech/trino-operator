#!/usr/bin/env bash
# Check that every active Trino node announces an https:// URI. The announced URI is the address the
# coordinator sends tasks to and the workers exchange data over, so with internal TLS on it has to be
# https://, not http://...:8080. The worker registers over the HTTPS discovery.uri either way, so
# registration and readiness checks cannot see this.
#
#   check_node_uris.sh <namespace> none|tls|tls_auth
set -euo pipefail

USAGE="usage: check_node_uris.sh <namespace> none|tls|tls_auth"
NAMESPACE="${1:?$USAGE}"
MODE="${2:?$USAGE}"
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

QUERY="SELECT http_uri FROM system.runtime.nodes WHERE state = 'active' ORDER BY http_uri"

exec_curl() {
  kubectl exec -n "$NAMESPACE" "$FROM_POD" -c trino -- \
    curl -sSf --max-time 10 "${CURL_AUTH[@]}" "$@"
}

response=$(exec_curl -X POST -H "X-Trino-User: admin" --data "$QUERY" "$ENDPOINT/v1/statement")

# Collect the rows of every page until the query has no nextUri. Bounded, so a stuck query fails
# instead of hanging.
uris=()
finished=false
for _ in $(seq 1 30); do
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino rejected the query: $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi
  while IFS= read -r uri; do
    [ -n "$uri" ] && uris+=("$uri")
  done < <(echo "$response" | jq -r '.data[]?[0]')

  next=$(echo "$response" | jq -r '.nextUri // empty')
  if [ -z "$next" ]; then
    finished=true
    break
  fi
  response=$(exec_curl "$next")
done

if [ "$finished" != true ]; then
  echo "[FAIL] the query never finished"
  exit 1
fi
if [ "${#uris[@]}" -eq 0 ]; then
  echo "[FAIL] the query returned no active nodes"
  exit 1
fi

for uri in "${uris[@]}"; do
  if [[ "$uri" != https://* ]]; then
    echo "[FAIL] a node announces $uri, so coordinator-worker traffic to it is not TLS. All nodes: ${uris[*]}"
    exit 1
  fi
done
echo "[OK] every node announces an https:// URI: ${uris[*]}"
