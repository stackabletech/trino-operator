#!/usr/bin/env bash
# Upload delta-table/ into the `trino` bucket under delta-table/, from the Garage pod's s3-client
# container, as the files of a Delta Lake table that Trino registers later.
#
#   upload_delta_table.sh <namespace>
#
# The SigV4 region and key pair are Garage's, from garage.yaml.
set -euo pipefail

NAMESPACE="$1"
POD=$(kubectl -n "$NAMESPACE" get pod -l app=garage -o jsonpath='{.items[0].metadata.name}')

kubectl cp -n "$NAMESPACE" -c s3-client delta-table "$POD:/tmp/delta-table"
# shellcheck disable=SC2016 # expanded by the shell in the container
kubectl -n "$NAMESPACE" exec "$POD" -c s3-client -- sh -euc '
  cd /tmp
  find delta-table -type f | while read -r file; do
    # Garage rejects the signature of a path with a literal `=`, as the partition directories have.
    key=$(echo "$file" | sed "s/=/%3D/g")
    curl --fail --silent --show-error \
      --aws-sigv4 "aws:amz:region-1:s3" \
      --user "GK31c0ffee31c0ffee31c0ffee:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" \
      --upload-file "$file" "http://127.0.0.1:3900/trino/$key"
    echo "uploaded $file"
  done
'
