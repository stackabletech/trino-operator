#!/usr/bin/env bash
# Check that every active Trino node announces a URI with the expected scheme, https by default. The
# announced URI is the address the coordinator sends tasks to and the workers exchange data over, so
# with internal TLS on it has to be https://, not http://...:8080. The worker registers over the
# HTTPS discovery.uri either way, so registration and readiness checks cannot see this.
#
#   check_node_uris.sh <namespace> none|tls|tls_auth [http|https]
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/trino_client.sh"

USAGE="usage: check_node_uris.sh <namespace> none|tls|tls_auth [http|https]"
SCHEME="${3:-https}"
case "$SCHEME" in
  http|https) ;;
  *) echo "$USAGE"; exit 1 ;;
esac
trino_client_init "${1:?$USAGE}" "${2:?$USAGE}"

trino_query "SELECT http_uri FROM system.runtime.nodes WHERE state = 'active' ORDER BY http_uri"
uris=()
while IFS= read -r uri; do
  [ -n "$uri" ] && uris+=("$uri")
done < <(jq -r '.[0]' <<< "$TRINO_ROWS")

if [ "${#uris[@]}" -eq 0 ]; then
  echo "[FAIL] the query returned no active nodes"
  exit 1
fi

for uri in "${uris[@]}"; do
  if [[ "$uri" != "$SCHEME"://* ]]; then
    echo "[FAIL] a node announces $uri, expected $SCHEME://. All nodes: ${uris[*]}"
    exit 1
  fi
done
echo "[OK] every node announces a URI with scheme $SCHEME: ${uris[*]}"
