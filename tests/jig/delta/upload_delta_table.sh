#!/usr/bin/env bash
#   upload_delta_table.sh <namespace> <s3 region> <access key> <secret key>
set -euo pipefail

NAMESPACE="$1"
REGION="$2"
ACCESS_KEY="$3"
SECRET_KEY="$4"
POD=$(kubectl -n "$NAMESPACE" get pod -l app=garage -o jsonpath='{.items[0].metadata.name}')

kubectl cp -n "$NAMESPACE" -c s3-client delta-table "$POD:/tmp/delta-table"
# shellcheck disable=SC2016 # expanded by the shell in the container
kubectl -n "$NAMESPACE" exec "$POD" -c s3-client -- sh -euc '
  cd /tmp
  find delta-table -type f | while read -r file; do
    # Garage rejects the signature of a path with a literal `=`, as the partition directories have.
    key=$(echo "$file" | sed "s/=/%3D/g")
    curl --fail --silent --show-error \
      --aws-sigv4 "aws:amz:$1:s3" \
      --user "$2:$3" \
      --upload-file "$file" "http://127.0.0.1:3900/trino/$key"
    echo "uploaded $file"
  done
' sh "$REGION" "$ACCESS_KEY" "$SECRET_KEY"
