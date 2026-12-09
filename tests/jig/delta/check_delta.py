#!/usr/bin/env python
# Usage: check_delta.py -c <coordinator host>
#
# Registers the uploaded Delta Lake table, reads it, deletes the rows of one value and reads again.
# The delete commits a new version of the table to its `_delta_log` on S3, which the metastore only
# locates, so the second read passes only if Trino can write the table as well as read it.
import argparse
import sys
import warnings

import trino

warnings.simplefilter("ignore")

# The table holds 50,000 rows, 5,000 for each of text0 to text9.
COUNT = "SELECT count(*) FROM delta.default.delta_table WHERE text = 'text5'"


def run(cursor, statement):
    print(f"$ {statement}")
    cursor.execute(statement)
    return cursor.fetchall()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--coordinator", required=True)
    args = parser.parse_args()

    conn = trino.dbapi.connect(
        host=args.coordinator,
        port=8443,
        user="admin",
        http_scheme="https",
        auth=trino.auth.BasicAuthentication("admin", "admin"),
        verify=False,
        session_properties={"query_max_execution_time": "60s"},
    )
    cursor = conn.cursor()

    run(cursor, "DROP TABLE IF EXISTS delta.default.delta_table")
    run(
        cursor,
        "CALL delta.system.register_table(schema_name => 'default', table_name => 'delta_table', "
        "table_location => 's3a://trino/delta-table')",
    )

    ((total,),) = run(cursor, "SELECT count(*) FROM delta.default.delta_table")
    if total != 50000:
        sys.exit(f"[FAIL] expected 50000 rows in the table, got {total}")
    ((before,),) = run(cursor, COUNT)
    if before != 5000:
        sys.exit(f"[FAIL] expected 5000 rows of text5, got {before}")

    run(cursor, "DELETE FROM delta.default.delta_table WHERE text = 'text5'")

    ((after,),) = run(cursor, COUNT)
    if after != 0:
        sys.exit(f"[FAIL] expected no rows of text5 after the delete, got {after}")
    ((remaining,),) = run(cursor, "SELECT count(*) FROM delta.default.delta_table")
    if remaining != 45000:
        sys.exit(f"[FAIL] expected 45000 rows after the delete, got {remaining}")

    print(
        "[OK] read 5000 rows of text5 from the Delta Lake table, deleted them, and 45000 remain"
    )
