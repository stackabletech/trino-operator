#!/usr/bin/env python
# Usage: emit_lineage.py -c <coordinator host>
#
# Runs a CREATE TABLE AS SELECT, so the OpenLineage event listener has something to emit: the
# plugin's default `include-query-types` filters out a plain SELECT. The input dataset is
# `tpch.tiny.nation`, the output the blackhole table `nation_copy`.
import argparse

import trino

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

    cursor.execute("CREATE SCHEMA IF NOT EXISTS blackhole.lineage_test")
    cursor.fetchall()
    cursor.execute("DROP TABLE IF EXISTS blackhole.lineage_test.nation_copy")
    cursor.fetchall()
    cursor.execute(
        "CREATE TABLE blackhole.lineage_test.nation_copy AS SELECT * FROM tpch.tiny.nation"
    )
    rows = cursor.fetchone()[0]
    assert rows == 25, f"CTAS wrote {rows} rows, expected 25"
