"""Subprocess worker: stream a generation scan and report peak RSS.

Used by the memory-budget test so that the measured resident-set size is
the scanner's own footprint, not the pytest process that has already
touched the database.
"""

import argparse
import json
import resource
import sys

import plyvel
from plyvel.reclaim import GenerationNamespace


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("db_path")
    parser.add_argument("prefixes", help="comma separated hex prefixes")
    parser.add_argument("--lru-cache-mb", type=int, default=1)
    parser.add_argument("--baseline", action="store_true",
                        help="open the DB and measure RSS without scanning")
    args = parser.parse_args()

    db = plyvel.DB(
        args.db_path,
        create_if_missing=False,
        lru_cache_size=args.lru_cache_mb * 1024 * 1024,
    )
    seen = 0
    checksum = 0
    try:
        if not args.baseline:
            for hexf in args.prefixes.split(","):
                namespace = GenerationNamespace(db, bytes.fromhex(hexf))
                for generation, local_key, value in \
                        namespace.scan_generations():
                    seen += 1
                    checksum = (checksum + generation + len(local_key)
                                + len(value)) & 0xFFFFFFFF
    finally:
        db.close()

    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS reports ru_maxrss in bytes; Linux in kilobytes.
    if sys.platform == "darwin":
        peak_rss = usage.ru_maxrss
    else:
        peak_rss = usage.ru_maxrss * 1024
    print(json.dumps({"seen": seen, "checksum": checksum,
                      "peak_rss": peak_rss}))


if __name__ == "__main__":
    main()
