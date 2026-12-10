#!/usr/bin/env python
#   login.py <coordinator host> <user> <password> accepted|refused
#
# "refused" passes only on HTTP 401, so an unreachable coordinator cannot pass for a refusal. The
# host has to be a name the certificate carries.
import sys

import trino
from trino.exceptions import HttpError

TLS_CA = "/stackable/tls/ca.crt"

coordinator, user, password, expected = sys.argv[1:]
if expected not in ("accepted", "refused"):
    sys.exit(f"[FAIL] expected 'accepted' or 'refused', got {expected!r}")

conn = trino.dbapi.connect(
    host=coordinator,
    port=8443,
    user=user,
    http_scheme="https",
    auth=trino.auth.BasicAuthentication(user, password),
    verify=TLS_CA,
)
cursor = conn.cursor()

try:
    cursor.execute("SELECT current_user")
    (current_user,) = cursor.fetchone()
except HttpError as error:
    if expected == "refused" and "error 401" in str(error):
        print(f"[OK] Trino refused {user}: {error}")
        sys.exit(0)
    sys.exit(f"[FAIL] Trino answered {user}'s login with {error}")

if expected == "refused":
    sys.exit(f"[FAIL] Trino accepted {user}, expected HTTP 401")
if current_user != user:
    sys.exit(f"[FAIL] logged in as {user}, but the query ran as {current_user}")
print(f"[OK] Trino accepted {user}")
