#!/usr/bin/env python
import argparse
import json

import trino


class CheckError(Exception):
    """A check did not get the outcome it expects."""


def get_http_connection(host, user):
    return trino.dbapi.connect(
        host=host,
        port=8080,
        user=user,
        http_scheme="http",
    )


def get_https_connection(host, user, verify):
    return trino.dbapi.connect(
        host=host, port=8443, user=user, http_scheme="https", verify=verify
    )


def get_authenticated_https_connection(host, user, password, verify):
    return trino.dbapi.connect(
        host=host,
        port=8443,
        user=user,
        http_scheme="https",
        auth=trino.auth.BasicAuthentication(user, password),
        verify=verify,
    )


def test_query(conn, query):
    cursor = conn.cursor()
    cursor.execute(query)


def test_query_failure(conn, query, expected_error, failure_message):
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        raise CheckError(failure_message)
    except expected_error:
        pass


def test_query_result(conn, query, expected):
    """Run a query that returns one value and compare it with the expected one."""
    cursor = conn.cursor()
    cursor.execute(query)
    rows = cursor.fetchall()
    if not rows or rows[0][0] != expected:
        raise CheckError(f"'{query}' returned {rows}, expected {expected}")


def test_node_uris(conn):
    """Check that every active node announces an https URI."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT http_uri FROM system.runtime.nodes WHERE state = 'active' ORDER BY http_uri"
    )
    uris = [row[0] for row in cursor.fetchall()]
    if not uris:
        raise CheckError("No active nodes found")
    other_uris = [uri for uri in uris if not uri.startswith("https://")]
    if other_uris:
        raise CheckError(f"Expected only https node URIs, got {uris}")


def read_json(config_path):
    with open(config_path, "r") as stream:
        config = json.load(stream)
    return config


if __name__ == "__main__":
    # Construct an argument parser
    all_args = argparse.ArgumentParser()
    # Add arguments to the parser
    all_args.add_argument(
        "-n", "--namespace", required=True, help="Namespace the test is running in"
    )

    args = vars(all_args.parse_args())
    namespace = args["namespace"]

    conf = read_json(
        "/tmp/test-config.json"
    )  # config file to indicate our test script if auth / tls is used or not
    coordinator_host = (
        f"trino-coordinator-default-headless.{namespace}.svc.cluster.local"
    )
    trusted_ca = "/stackable/trusted/ca.crt"  # will be mounted from secret op
    untrusted_ca = "/stackable/untrusted-cert.crt"  # some random CA
    query = "SHOW CATALOGS"

    # We expect these to work
    if conf["useAuthentication"]:
        conn = get_authenticated_https_connection(
            coordinator_host, "admin", "admin", trusted_ca
        )
        test_query(conn, query)
    elif conf["useTls"]:
        conn = get_https_connection(coordinator_host, "admin", trusted_ca)
        test_query(conn, query)
    else:
        conn = get_http_connection(coordinator_host, "admin")
        test_query(conn, query)

    test_query_result(conn, "SELECT count(*) FROM tpch.tiny.lineitem", 60175)
    if conf["useInternalTls"]:
        test_node_uris(conn)

    # We expect these to fail
    if conf["useAuthentication"]:
        conn = get_authenticated_https_connection(
            coordinator_host, "admin", "admin", untrusted_ca
        )
        test_query_failure(
            conn,
            query,
            trino.exceptions.TrinoConnectionError,
            "Could connect with wrong certificate",
        )
        conn = get_authenticated_https_connection(
            coordinator_host, "admin", "wrong_password", trusted_ca
        )
        test_query_failure(
            conn, query, trino.exceptions.HttpError, "Could connect with wrong password"
        )
        conn = get_authenticated_https_connection(
            coordinator_host, "wrong_user", "wrong_password", trusted_ca
        )
        test_query_failure(
            conn,
            query,
            trino.exceptions.HttpError,
            "Could connect with wrong user and password",
        )
    elif conf["useTls"]:
        conn = get_https_connection(coordinator_host, "admin", untrusted_ca)
        test_query_failure(
            conn,
            query,
            trino.exceptions.TrinoConnectionError,
            "Could connect with wrong certificate",
        )

    print("All TLS tests finished successfully!")
