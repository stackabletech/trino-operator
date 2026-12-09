#!/usr/bin/env bash
# Reach the coordinator through the address its Listener published, and ask it how many workers it
# has.
#
# Connecting by Service name from inside the cluster would go over the ClusterIP like any other
# in-cluster call and never touch the node port, so `cluster-internal` in place of
# `external-unstable` would fail only the `spec.type: NodePort` shape assertion.
#
# The address comes from `Listener.status.ingressAddresses`, which is the listener-operator's
# own published answer to "where is this reachable", and the request is made from a pod that is not
# the coordinator so it goes out to the node and back through kube-proxy.
#
# Measured 2026-08-15: the same address is reachable from the *host* too, which would be the
# stronger test: it is what "externally reachable" means. Left in-cluster because it does not
# depend on a CI runner being able to route to the cluster's node IPs.
set -euo pipefail

NAMESPACE="$1"
EXPECTED_WORKERS="$2"

# Every field here is the listener-operator's output, so an empty one is a real failure rather than
# a missing prerequisite: the Listener exists and never got an address.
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

# From the worker rather than a purpose-built helper pod: it is already running, it has curl, and a
# worker reaching the coordinator by its external address is a legible thing for the test to do.
# `--insecure` because the certificate is issued for the coordinator's in-cluster names and this
# deliberately connects by node IP, whether the certificate is trusted is `tls`'s business.
FROM_POD=trino-worker-default-0
QUERY="SELECT count(*) FROM system.runtime.nodes WHERE coordinator = false AND state = 'active'"

call() {
  kubectl exec -n "$NAMESPACE" "$FROM_POD" -c trino -- \
    curl -sf --max-time 10 --insecure -u admin:admin "$@"
}

response=$(call -X POST -H "X-Trino-User: admin" --data "$QUERY" \
  "https://$ADDRESS:$PORT/v1/statement")

# Trino answers with a chain of pages; follow nextUri until one carries data. Bounded so a stuck
# query fails the test rather than hanging to the task deadline.
for _ in $(seq 1 30); do
  if echo "$response" | jq -e '.error' > /dev/null 2>&1; then
    echo "[FAIL] Trino rejected the query: $(echo "$response" | jq -c '.error.message')"
    exit 1
  fi

  data=$(echo "$response" | jq -r '.data[0][0] // empty')
  if [ -n "$data" ]; then
    if [ "$data" -eq "$EXPECTED_WORKERS" ]; then
      echo "[OK] $data of $EXPECTED_WORKERS worker(s), answered through the published address"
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
  response=$(call "$next")
done

echo "[FAIL] the query never produced a result"
exit 1
