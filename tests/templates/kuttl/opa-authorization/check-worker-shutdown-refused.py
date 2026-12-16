#!/usr/bin/env python
"""A client claiming the user name the operator's preStop hook used to send must not be able to
shut down a worker.

Workers have no authentication of their own, so Trino takes the user from the `X-Trino-User`
header. Every Pod that can reach a worker can send any name. The shutdown must therefore not
depend on a user name: the operator authenticates it with Trino's internal JWT instead.

Run before the graceful shutdown test, which stops the cluster.
"""

import argparse
import sys

import requests
import urllib3

urllib3.disable_warnings()

# The user name the preStop hook of operator versions before the fix sent, and one nobody allows.
USERS = ["graceful-shutdown-user", "mallory"]


def check_refused(response, what):
    # 401 or 403 both mean "not allowed". Anything else, 200 in particular, is the vulnerability.
    assert response.status_code in (401, 403), (
        f"{what}: expected 401 or 403, got {response.status_code}: {response.text[:200]}"
    )
    print(f"[OK] {what}: refused with {response.status_code}")


def worker_state(session, worker):
    response = session.get(f"{worker}/v1/info/state")
    response.raise_for_status()
    return response.json()


def main():
    args = argparse.ArgumentParser()
    args.add_argument("-n", "--namespace", required=True)
    args.add_argument(
        "--worker",
        help="base URL of the worker, default: the headless Service of the default role group",
    )
    args = args.parse_args()
    worker = (
        args.worker
        or f"https://trino-worker-default-headless.{args.namespace}.svc.cluster.local:8443"
    )

    session = requests.Session()
    session.verify = False

    state = worker_state(session, worker)
    assert state == "ACTIVE", f"the worker must be ACTIVE before the test, got {state}"

    for user in USERS:
        headers = {"Content-type": "application/json", "X-Trino-User": user}
        check_refused(
            session.put(
                f"{worker}/v1/info/state", data='"SHUTTING_DOWN"', headers=headers
            ),
            f"PUT /v1/info/state as {user}",
        )

    # The request must not have had any effect either.
    state = worker_state(session, worker)
    assert state == "ACTIVE", f"the worker must still be ACTIVE, got {state}"
    print("[OK] the worker is still ACTIVE")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"[FAIL] {e}")
        sys.exit(1)
