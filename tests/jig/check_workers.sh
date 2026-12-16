#!/usr/bin/env bash
# Count the workers registered with the coordinator by running a query. A ready worker pod has not
# necessarily registered yet.
#
#   check_workers.sh <namespace> <expected workers> none|tls|tls_auth [<pod> <base url>]
# `tls_auth` logs in as admin/admin, so a case using it needs that user in its password Secret.
# By default the query goes from the coordinator's pod to localhost. `<pod>` and `<base url>` send it
# from another pod to another address instead.
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/trino_client.sh"

USAGE="usage: check_workers.sh <namespace> <expected workers> none|tls|tls_auth [<pod> <base url>]"
if [ $# -ne 3 ] && [ $# -ne 5 ]; then
  echo "$USAGE"
  exit 1
fi
EXPECTED_WORKERS="$2"
trino_client_init "$1" "$3" "${@:4}"

trino_query "SELECT count(*) FROM system.runtime.nodes WHERE coordinator = false AND state = 'active'"
data=$(trino_first_value)
if [ -z "$data" ]; then
  echo "[FAIL] the query finished without returning a row"
  exit 1
fi
if [ "$data" != "$EXPECTED_WORKERS" ]; then
  echo "[FAIL] expected $EXPECTED_WORKERS active worker(s), Trino reports $data"
  exit 1
fi
echo "[OK] $data of $EXPECTED_WORKERS worker(s) registered, asked $ENDPOINT from $FROM_POD"
