#!/usr/bin/env python
#   check_oauth_login.py <Trino UI URL>
#
# Logs in to the web UI through Keycloak's login form and passes when it ends up back at the UI.
import sys

import requests
from bs4 import BeautifulSoup

login_url = sys.argv[1]
session = requests.Session()
session.verify = "/stackable/tls/ca.crt"

result = session.get(login_url, timeout=30)
result.raise_for_status()
form = BeautifulSoup(result.text, "html.parser").form
if form is None:
    sys.exit(f"[FAIL] {result.url} has no login form")

result = session.post(
    form["action"], data={"username": "test", "password": "test"}, timeout=30
)
result.raise_for_status()
if result.url != login_url:
    sys.exit(f"[FAIL] expected a redirect back to {login_url}, ended at {result.url}")
print(f"[OK] logged in to {login_url} through Keycloak")
