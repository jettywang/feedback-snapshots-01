"""Generate two identical tar archives plus a shared manifest.

Usage::

    python -m archive_gateway.build_data data --large-mb 8 --small 40
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from archive_gateway.manifest import load_manifest, make_tar, write_manifest


def _payload(seed: str, size: int) -> bytes:
    digest = hashlib.sha256(seed.encode()).digest()
    blocks = size // len(digest) + 1
    return (digest * blocks)[:size]


def build(data_dir: str | Path, *, large_mb: int, small_count: int, small_kb: int) -> Path:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    files: dict[str, bytes] = {}
    files["large.bin"] = _payload("large.bin", large_mb * 1024 * 1024)
    for index in range(small_count):
        name = f"small/{index:03d}.bin"
        files[name] = _payload(name, small_kb * 1024)

    entries = make_tar(data_dir / "archive-a.tar", files)
    make_tar(data_dir / "archive-b.tar", files)
    write_manifest(entries, data_dir / "manifest.json")
    return data_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_dir", nargs="?", default="data")
    parser.add_argument("--large-mb", type=int, default=8)
    parser.add_argument("--small-count", type=int, default=40)
    parser.add_argument("--small-kb", type=int, default=4)
    args = parser.parse_args()
    data_dir = build(
        args.data_dir,
        large_mb=args.large_mb,
        small_count=args.small_count,
        small_kb=args.small_kb,
    )
    total = sum(
        entry.size for entry in load_manifest(data_dir / "manifest.json").values()
    )
    print(f"wrote archives to {data_dir} ({total} bytes per archive)")


if __name__ == "__main__":
    main()
