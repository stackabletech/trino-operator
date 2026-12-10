#!/usr/bin/env python
# Usage: read_spooled_segment.py -c <coordinator host>
#
# Passes once one segment arrives spooled, as a URI into the spooling location rather than inline,
# and decodes to customer rows.
import argparse
import sys
import warnings

import trino
from trino.client import DecodableSegment, SegmentIterator, SpooledSegment
from trino.mapper import NoOpRowMapper

warnings.simplefilter("ignore")

# Trino returns the first few segments inline.
MAX_SEGMENTS = 100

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
    cursor = conn.cursor("segment")
    cursor.execute("SELECT * FROM tpch.sf100.customer")

    inline = 0
    for decodable in cursor:
        if not isinstance(decodable, DecodableSegment):
            print(f"the server returned rows, not segments: {str(decodable)[:100]}")
            sys.exit(1)
        if isinstance(decodable.segment, SpooledSegment):
            rows = list(SegmentIterator(decodable, NoOpRowMapper()))
            cursor.cancel()
            conn.close()
            if not rows or not str(rows[0][1]).startswith("Customer#"):
                print(
                    f"spooled segment {decodable.segment.uri} decoded to {len(rows)} rows, first: {rows[:1]}"
                )
                sys.exit(1)
            print(
                f"{inline} inline segments, then a spooled {decodable.encoding} segment of {len(rows)} rows"
            )
            sys.exit(0)
        inline += 1
        if inline >= MAX_SEGMENTS:
            break

    cursor.cancel()
    conn.close()
    print(f"{inline} segments, none spooled")
    sys.exit(1)
