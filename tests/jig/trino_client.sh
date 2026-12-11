# shellcheck shell=bash
# Helpers for the jig scripts that talk to Trino's client protocol. Source this file, then call
# trino_client_init before the other functions.
#
# Requests run with curl inside a Trino pod, so no port has to be forwarded. A query leaves its last
# page in TRINO_RESPONSE, its nextUri in TRINO_NEXT (empty once it is done) and the rows it has
# returned so far in TRINO_ROWS, one JSON array per line. Every failure exits the calling script.

# trino_client_init <namespace> none|tls|tls_auth [<pod> <base url>]
#
# Sets NAMESPACE, ENDPOINT, CURL_AUTH and FROM_POD. By default requests go from the coordinator's pod
# to localhost. `<pod>` and `<base url>` send them from another pod to another address instead.
trino_client_init() {
  local usage="usage: trino_client_init <namespace> none|tls|tls_auth [<pod> <base url>]"
  NAMESPACE="${1:?$usage}"
  # `--insecure`, because localhost and node IPs are not names the certificate carries.
  case "${2:?$usage}" in
    none)     ENDPOINT="http://localhost:8080"  ; CURL_AUTH=() ;;
    tls)      ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure) ;;
    tls_auth) ENDPOINT="https://localhost:8443" ; CURL_AUTH=(--insecure -u admin:admin) ;;
    *) echo "[FAIL] unknown client_security mode '$2'"; exit 1 ;;
  esac

  if [ $# -eq 4 ]; then
    FROM_POD="pod/$3"
    ENDPOINT="$4"
  elif [ $# -eq 2 ]; then
    FROM_POD=$(kubectl get pods -n "$NAMESPACE" \
      -l app.kubernetes.io/component=coordinator -o name | head -1)
    if [ -z "$FROM_POD" ]; then
      echo "[FAIL] no coordinator pod in $NAMESPACE"
      exit 1
    fi
  else
    echo "$usage"
    exit 1
  fi
}

# Runs curl with the given arguments in FROM_POD.
trino_curl() {
  kubectl exec -n "$NAMESPACE" "$FROM_POD" -c trino -- \
    curl -sSf --max-time 10 "${CURL_AUTH[@]}" "$@"
}

# trino_submit <query>
#
# Starts a query as admin and reads its first page.
trino_submit() {
  TRINO_QUERY="$1"
  TRINO_ROWS=""
  TRINO_RESPONSE=$(trino_curl -X POST -H "X-Trino-User: admin" --data "$TRINO_QUERY" \
    "$ENDPOINT/v1/statement")
  trino_read_page
}

# Fetches the page TRINO_NEXT points to and reads it.
trino_next_page() {
  TRINO_RESPONSE=$(trino_curl "$TRINO_NEXT")
  trino_read_page
}

# Fails if TRINO_RESPONSE carries an error, adds its rows to TRINO_ROWS and sets TRINO_NEXT.
trino_read_page() {
  if echo "$TRINO_RESPONSE" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino failed '$TRINO_QUERY': $(echo "$TRINO_RESPONSE" | jq -c '.error.message')"
    exit 1
  fi
  local rows
  rows=$(echo "$TRINO_RESPONSE" | jq -c '.data[]?')
  if [ -n "$rows" ]; then
    TRINO_ROWS+="$rows"$'\n'
  fi
  TRINO_NEXT=$(echo "$TRINO_RESPONSE" | jq -r '.nextUri // empty')
}

# trino_query <query>
#
# Runs a query to the end, so TRINO_ROWS holds all its rows. Bounded, so a stuck query fails instead
# of hanging.
trino_query() {
  trino_submit "$1"
  local _
  for _ in $(seq 1 120); do
    if [ -z "$TRINO_NEXT" ]; then
      return 0
    fi
    trino_next_page
  done
  echo "[FAIL] '$TRINO_QUERY' never finished"
  exit 1
}

# Prints the first column of the first row in TRINO_ROWS, or nothing if there is no row.
trino_first_value() {
  head -n 1 <<< "$TRINO_ROWS" | jq -r '.[0] // empty'
}
