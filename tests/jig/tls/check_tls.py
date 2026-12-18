#!/usr/bin/env python
"""Check that Trino accepts the connections it should and refuses the ones it should not."""

import argparse
import sys

import trino

COORDINATOR = "trino-coordinator-default-headless.{namespace}.svc.cluster.local"
TRUSTED_CA = "/stackable/trusted/ca.crt"
UNTRUSTED_CA = "/stackable/untrusted-cert.crt"  # a CA that signed nothing here
QUERY = "SHOW CATALOGS"
CERT_REJECTED = "CERTIFICATE_VERIFY_FAILED"


def plain(host, user="admin"):
    return trino.dbapi.connect(host=host, port=8080, user=user, http_scheme="http")


def secure(host, verify, user="admin", password=None):
    auth = trino.auth.BasicAuthentication(user, password) if password else None
    return trino.dbapi.connect(
        host=host, port=8443, user=user, http_scheme="https", verify=verify, auth=auth
    )


def must_work(what, conn):
    try:
        conn.cursor().execute(QUERY)
    except Exception as e:  # noqa: BLE001, the point is to report whatever went wrong
        fail(f"{what}: expected the query to succeed, got {type(e).__name__}: {e}")
    print(f"[OK] {what}")


def observe(what, conn):
    """Print what happens without asserting either outcome."""
    try:
        conn.cursor().execute(QUERY)
        print(f"[NOTE] {what} answered")
    except Exception as e:  # noqa: BLE001
        print(f"[NOTE] {what} was refused ({type(e).__name__})")


def must_fail(what, conn, expected, reason):
    """Pass only when the query raises `expected` with `reason` in its message.

    Any other error fails the check, so an unreachable coordinator or a missing CA file cannot pass
    for the refusal under test.
    """
    try:
        conn.cursor().execute(QUERY)
    except expected as e:
        if reason not in str(e):
            fail(
                f"{what}: expected a refusal with {reason!r}, got {type(e).__name__}: {e}"
            )
        print(f"[OK] {what} was refused ({reason})")
        return
    except Exception as e:  # noqa: BLE001
        fail(
            f"{what}: expected {expected.__name__} with {reason!r}, got {type(e).__name__}: {e}"
        )
    fail(f"{what}: this SUCCEEDED and must not have")


def fail(message):
    print(f"[FAIL] {message}")
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument(
        "-m",
        "--mode",
        required=True,
        choices=["none", "tls", "tls_auth"],
        help="the client_security dimension for this combination",
    )
    parser.add_argument(
        "--internal-tls",
        required=True,
        type=lambda v: v.lower() == "true",
        help="the use_internal_tls dimension: 8080 is checked by check-http-closed instead",
    )
    args = parser.parse_args()
    host = COORDINATOR.format(namespace=args.namespace)

    if args.mode == "none":
        must_work("plaintext on 8080", plain(host))
        print("Nothing to refuse: this combination has no TLS.")
        return

    if args.mode == "tls":
        must_work("https with the real CA", secure(host, TRUSTED_CA))
        must_fail(
            "https with an untrusted CA",
            secure(host, UNTRUSTED_CA),
            trino.exceptions.TrinoConnectionError,
            CERT_REJECTED,
        )
        observe("plaintext on 8080", plain(host))
        return

    # With authentication on, Trino refuses to authenticate over HTTP at all: 403 "Authentication
    # over HTTP is not enabled". With internal TLS as well, 8080 has no listener to answer at all;
    # check-http-closed decides that.
    if args.internal_tls:
        observe("plaintext on 8080", plain(host))
    else:
        must_fail(
            "a query over plaintext 8080",
            plain(host),
            trino.exceptions.HttpError,
            "error 403",
        )

    must_work(
        "https with the right password", secure(host, TRUSTED_CA, password="admin")
    )
    must_fail(
        "https with an untrusted CA",
        secure(host, UNTRUSTED_CA, password="admin"),
        trino.exceptions.TrinoConnectionError,
        CERT_REJECTED,
    )
    must_fail(
        "https with the wrong password",
        secure(host, TRUSTED_CA, password="wrong"),
        trino.exceptions.HttpError,
        "error 401",
    )
    must_fail(
        "https as an unknown user",
        secure(host, TRUSTED_CA, user="nobody", password="wrong"),
        trino.exceptions.HttpError,
        "error 401",
    )


if __name__ == "__main__":
    main()
    print("All TLS checks passed.")
