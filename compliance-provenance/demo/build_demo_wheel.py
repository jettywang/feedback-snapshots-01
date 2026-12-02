"""Build the tiny review demo wheel using only the Python standard library.

The wheel is a *normal* wheel: METADATA / WHEEL / RECORD / entry_points.txt /
top_level.txt plus one publisher-owned structured provenance sidecar
``compliance/release-approval.json`` that declares the publisher-side release
approval (same purpose as the caller's deployment approval, different scope).

RECORD hashes use the PEP 376 urlsafe-base64-sha256 form, exactly like the
``wheel`` build backend would produce.  The archive uses a fixed zip timestamp so
repeated builds are byte-reproducible.

Usage:
    python build_demo_wheel.py [--out DIR]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import zipfile
from pathlib import Path

DISTRIBUTION = "compliance_demo"
VERSION = "1.0.0"
DIST_INFO = f"{DISTRIBUTION}-{VERSION}.dist-info"
WHEEL_FILENAME = f"{DISTRIBUTION}-{VERSION}-py3-none-any.whl"
FIXED_ZIP_TIME = (2026, 12, 3, 0, 0, 0)

PACKAGE_INIT = '''\
"""Tiny demo package whose wheel carries a publisher release approval."""

__version__ = "1.0.0"


def hello(name: str = "reviewer") -> str:
    """Return a deterministic greeting used by the smoke test."""
    return f"compliance_demo {__version__} says hello, {name}."


def main() -> None:
    """Console-script entry point (declared in entry_points.txt)."""
    print(hello())


if __name__ == "__main__":
    main()
'''

PACKAGE_MAIN = '''\
from compliance_demo import main

if __name__ == "__main__":
    main()
'''

METADATA = f"""\
Metadata-Version: 2.1
Name: {DISTRIBUTION}
Version: {VERSION}
Summary: Tiny wheel for wheel-vs-deployer metadata attribution review
Author: Acme Wheel Release Team
Author-email: release@example.com
License: MIT
Requires-Python: >=3.10
Classifier: Programming Language :: Python :: 3
Classifier: Programming Language :: Python :: 3.12
Classifier: License :: OSI Approved :: MIT License
Project-URL: Release approval, https://approval.example/rel/REL-2026-0042
X-Publisher-Approval-Id: REL-2026-0042
X-Publisher-Approval-Reference: https://approval.example/rel/REL-2026-0042

"""

WHEEL_METADATA = """\
Wheel-Version: 1.0
Generator: compliance-provenance-demo/build_demo_wheel.py 0.1.0
Root-Is-Purelib: true
Tag: py3-none-any
"""

TOP_LEVEL = f"{DISTRIBUTION}\n"

ENTRY_POINTS = """\
[console_scripts]
compliance-demo = compliance_demo:main
"""

PUBLISHER_APPROVAL = {
    "schema": "publisher-approval/1",
    "purpose": "approval",
    "declared_by": "publisher:acme-wheel-release-team",
    "role": "release-owner",
    "approval_id": "REL-2026-0042",
    "approver": "release-board@example.com",
    "approval_reference": "https://approval.example/rel/REL-2026-0042",
    "approved_at": "2026-11-20T09:30:00Z",
    "scope": "artifact",
    "scope_target": f"{DISTRIBUTION}=={VERSION}",
    "statement": (
        "Publisher release approval: this wheel byteset was reviewed and "
        "approved for distribution; integrity is bound by the wheel RECORD."
    ),
}


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def wheel_files() -> dict[str, bytes]:
    """Return all wheel files except RECORD (RECORD is generated from these)."""

    return {
        f"{DISTRIBUTION}/__init__.py": PACKAGE_INIT.encode("utf-8"),
        f"{DISTRIBUTION}/__main__.py": PACKAGE_MAIN.encode("utf-8"),
        f"{DIST_INFO}/METADATA": METADATA.encode("utf-8"),
        f"{DIST_INFO}/WHEEL": WHEEL_METADATA.encode("utf-8"),
        f"{DIST_INFO}/top_level.txt": TOP_LEVEL.encode("utf-8"),
        f"{DIST_INFO}/entry_points.txt": ENTRY_POINTS.encode("utf-8"),
        f"{DIST_INFO}/compliance/release-approval.json": (
            json.dumps(PUBLISHER_APPROVAL, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8"),
    }


def build_record(files: dict[str, bytes]) -> bytes:
    lines: list[str] = []
    for arcname in sorted(files):
        data = files[arcname]
        lines.append(f"{arcname},sha256={record_hash(data)},{len(data)}")
    lines.append(f"{DIST_INFO}/RECORD,,")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_wheel(out_dir: str | Path) -> Path:
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    wheel_path = out_path / WHEEL_FILENAME

    files = wheel_files()
    record = build_record(files)

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for arcname in sorted([*files, f"{DIST_INFO}/RECORD"]):
            data = record if arcname.endswith("/RECORD") else files[arcname]
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o644 & 0xFFFF) << 16
            archive.writestr(info, data)

    wheel_path.write_bytes(buffer.getvalue())
    return wheel_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_out = Path(__file__).resolve().parents[1] / "out" / "dist"
    parser.add_argument("--out", type=Path, default=default_out)
    args = parser.parse_args()

    wheel_path = build_wheel(args.out)
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    print(f"built {wheel_path}")
    print(f"sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
