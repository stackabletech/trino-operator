#!/usr/bin/env bash
# Run a query whose result is one value through the coordinator's client endpoint, and compare the
# value with the expected one. A query that reads a table runs on the workers, so this checks the
# coordinator-to-worker path, which a query against system tables alone does not.
#
#   check_query.sh <namespace> none|tls|tls_auth <expected value> <query>
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/trino_client.sh"

USAGE="usage: check_query.sh <namespace> none|tls|tls_auth <expected value> <query>"
EXPECTED="${3:?$USAGE}"
QUERY="${4:?$USAGE}"
trino_client_init "${1:?$USAGE}" "${2:?$USAGE}"

trino_query "$QUERY"
data=$(trino_first_value)
if [ -z "$data" ]; then
  echo "[FAIL] '$QUERY' finished without returning a row"
  exit 1
fi
if [ "$data" != "$EXPECTED" ]; then
  echo "[FAIL] '$QUERY' returned $data, expected $EXPECTED"
  exit 1
fi
echo "[OK] '$QUERY' returned $data over $ENDPOINT"
