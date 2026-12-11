"""Runnable entrypoint for the archive gateway.

Build fixtures (once) and serve with a real ASGI server, e.g.::

    python -m archive_gateway.build_data data --large-mb 8
    ARCHIVE_GATEWAY_DATA=data granian --interface asgi archive_gateway.server:app

or, for the built-in uvicorn-style runner::

    python -m archive_gateway.server --data data --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import argparse
import os

from archive_gateway.app import create_app


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", default=os.environ.get("ARCHIVE_GATEWAY_DATA", "data"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--large-quota", type=int, default=4)
    parser.add_argument("--small-quota", type=int, default=16)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    app = create_app(
        data_dir=args.data,
        large_quota=args.large_quota,
        small_quota=args.small_quota,
    )

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


# ASGI target for ``granian --interface asgi archive_gateway.server:app``.
# Resolved lazily so importing the module never needs fixture data on disk.
def __getattr__(name: str):
    if name == "app":
        return create_app()
    raise AttributeError(name)


if __name__ == "__main__":
    main()
