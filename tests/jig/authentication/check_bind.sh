#!/bin/sh
# Bind as a directory's seeded user over both ports, from inside its OpenLDAP pod.
#
#   check_bind.sh <namespace> <server> <user>
#
# The user's password is its name. ldaps:// names the pod rather than localhost, because the
# certificate is issued for the pod's names.
set -eu

NAMESPACE="$1"
SERVER="$2"
USER_DN="cn=$3,ou=users,dc=example,dc=org"
BASE="ou=users,dc=example,dc=org"

ldapsearch -H ldap://localhost:1389 -D "$USER_DN" -w "$3" -b "$BASE" > /dev/null
echo "[OK] $USER_DN binds over ldap://"

LDAPTLS_CACERT=/tls/ca.crt ldapsearch -H "ldaps://$SERVER-0.$SERVER.$NAMESPACE.svc.cluster.local:1636" \
  -D "$USER_DN" -w "$3" -b "$BASE" > /dev/null
echo "[OK] $USER_DN binds over ldaps://"
