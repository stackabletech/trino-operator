#!/usr/bin/env python
# Usage: check_fte.py -c <coordinator host>
#
# Passes when a query with a shuffle (a join and an aggregation over tpch) returns the right rows and
# the coordinator ran it under the TASK retry policy. `retry_policy` is not a session property, so
# the policy is read from the query's info on the REST API.
import argparse
import sys
import warnings

import requests
import trino

warnings.simplefilter("ignore")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--coordinator", required=True)
    args = parser.parse_args()

    conn = trino.dbapi.connect(
        host=args.coordinator,
        port=8443,
        user="test",
        http_scheme="https",
        verify=False,
        session_properties={"query_max_execution_time": "60s"},
    )
    cursor = conn.cursor()

    # tpch.tiny has 25 nations and 1,500 customers, spread over every nation.
    cursor.execute(
        """
        SELECT nation.name, count(*)
        FROM tpch.tiny.customer
        JOIN tpch.tiny.nation ON customer.nationkey = nation.nationkey
        GROUP BY nation.name
        """
    )
    rows = cursor.fetchall()
    customers = sum(count for _, count in rows)
    if len(rows) != 25 or customers != 1500:
        sys.exit(
            f"[FAIL] expected 1500 customers in 25 nations, got {customers} in {len(rows)}"
        )

    info = requests.get(
        f"https://{args.coordinator}:8443/v1/query/{cursor.query_id}",
        headers={"X-Trino-User": "test"},
        verify=False,
        timeout=30,
    )
    info.raise_for_status()
    retry_policy = info.json()["retryPolicy"]
    if retry_policy != "TASK":
        sys.exit(
            f"[FAIL] query {cursor.query_id} ran with retry policy {retry_policy}, expected TASK"
        )

    print(
        f"[OK] query {cursor.query_id} ran with retry policy TASK and returned 1500 customers in 25 nations"
    )
