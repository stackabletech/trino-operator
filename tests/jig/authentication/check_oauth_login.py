#!/usr/bin/env python
# Walk the OpenID Connect login to Trino's web UI as a browser would.
#
#   check_oauth_login.py <Trino UI URL>
#
# Expects the UI to redirect to Keycloak's login form, posts the `test` user's credentials to it,
# and passes when Keycloak redirects back to the UI. Certificates are verified against
# REQUESTS_CA_BUNDLE.
import sys

import requests
from bs4 import BeautifulSoup

login_url = sys.argv[1]
session = requests.Session()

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
