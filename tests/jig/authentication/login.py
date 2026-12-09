#!/usr/bin/env python
# Log in to Trino with a password and check the answer against the expected one.
#
#   login.py <coordinator host> <user> <password> accepted|refused
#
# "accepted" passes when a query runs as that user. "refused" passes only on HTTP 401, so a
# coordinator that is down or unreachable cannot pass as one that refused the login. The certificate
# is verified against REQUESTS_CA_BUNDLE, so the host has to be a name the certificate carries.
import sys

import trino
from trino.exceptions import HttpError

coordinator, user, password, expected = sys.argv[1:]
if expected not in ("accepted", "refused"):
    sys.exit(f"[FAIL] expected 'accepted' or 'refused', got {expected!r}")

conn = trino.dbapi.connect(
    host=coordinator,
    port=8443,
    user=user,
    http_scheme="https",
    auth=trino.auth.BasicAuthentication(user, password),
)
cursor = conn.cursor()

try:
    cursor.execute("SELECT current_user")
    (current_user,) = cursor.fetchone()
except HttpError as error:
    if expected == "refused" and "401" in str(error):
        print(f"[OK] Trino refused {user}: {error}")
        sys.exit(0)
    sys.exit(f"[FAIL] Trino answered {user}'s login with {error}")

if expected == "refused":
    sys.exit(f"[FAIL] Trino accepted {user}, expected HTTP 401")
if current_user != user:
    sys.exit(f"[FAIL] logged in as {user}, but the query ran as {current_user}")
print(f"[OK] Trino accepted {user}")
