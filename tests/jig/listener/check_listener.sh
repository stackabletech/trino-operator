#!/usr/bin/env bash
#   check_listener.sh <namespace> <expected workers>
#
# Queries the coordinator at the address its Listener published, from a worker pod, so the request
# leaves through the node port instead of the ClusterIP a Service name would resolve to.
set -euo pipefail

NAMESPACE="$1"
EXPECTED_WORKERS="$2"

ADDRESS=$(kubectl get listener -n "$NAMESPACE" trino-coordinator \
  -o jsonpath='{.status.ingressAddresses[0].address}')
PORT=$(kubectl get listener -n "$NAMESPACE" trino-coordinator \
  -o jsonpath='{.status.ingressAddresses[0].ports.https}')

if [ -z "$ADDRESS" ] || [ -z "$PORT" ]; then
  echo "[FAIL] the Listener published no https ingress address"
  kubectl get listener -n "$NAMESPACE" trino-coordinator -o yaml | sed -n '/^status:/,$p'
  exit 1
fi
echo "[..] the Listener publishes $ADDRESS:$PORT"

exec "$(dirname "$0")/../check_workers.sh" "$NAMESPACE" "$EXPECTED_WORKERS" tls_auth \
  trino-worker-default-0 "https://$ADDRESS:$PORT"
