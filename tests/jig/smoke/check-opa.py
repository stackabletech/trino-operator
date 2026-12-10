#!/usr/bin/env python
import argparse
import sys

import trino
import trino.exceptions as trino_ex

if not sys.warnoptions:
    import warnings
warnings.simplefilter("ignore")


def get_connection(username, password, coordinator):
    """No session properties: setting one is an authorization decision the policy denies bob."""
    conn = trino.dbapi.connect(
        host=coordinator,
        port=8443,
        user=username,
        http_scheme="https",
        auth=trino.auth.BasicAuthentication(username, password),
        verify=False,
    )
    return conn


def test_user(user, password, coordinator, query):
    """True if the query runs, False if Trino denies it. Any other error is raised."""
    conn = get_connection(user, password, coordinator)
    cursor = conn.cursor()
    try:
        cursor.execute(query)
        cursor.fetchone()
        return True
    except trino_ex.TrinoUserError as error:
        if error.error_name == "PERMISSION_DENIED":
            return False
        raise


def main():
    all_args = argparse.ArgumentParser()
    all_args.add_argument(
        "-c",
        "--coordinator",
        required=True,
        help="Trino Coordinator Host to connect to",
    )

    args = vars(all_args.parse_args())
    coordinator = args["coordinator"]

    if not test_user("admin", "admin", coordinator, "SHOW CATALOGS"):
        print("User admin cannot show catalogs!")
        sys.exit(-1)
    if not test_user("admin", "admin", coordinator, "SHOW SCHEMAS FROM system"):
        print("User admin cannot select schemas from system")
        sys.exit(-1)
    if not test_user("bob", "bob", coordinator, "SHOW CATALOGS"):
        print("User bob cannot show catalogs!")
        sys.exit(-1)
    if test_user("bob", "bob", coordinator, "SHOW SCHEMAS FROM system"):
        print("User bob can show schemas from system. This should not be happening!")
        sys.exit(-1)

    print("Test check-opa.py succeeded!")


if __name__ == "__main__":
    main()
