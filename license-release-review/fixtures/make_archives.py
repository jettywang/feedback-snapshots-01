#!/usr/bin/env python3
"""Build the two drill archives from the loose metadata snippets.

Creates:
  archives/demo_release-1.4.2-py3-none-any.whl   -> demo_release-1.4.2.dist-info/METADATA (fixture A)
  archives/demo-release-1.4.2.tar.gz             -> demo-release-1.4.2/PKG-INFO (fixture B)

The archives are synthetic drill artifacts: they contain the metadata members
needed by the review prototype (plus minimal WHEEL metadata), not a full
installable distribution. Re-run to regenerate; offline and stdlib-only.
"""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
METADATA_DIR = HERE / "metadata"
ARCHIVE_DIR = HERE / "archives"

WHEEL_METADATA_MEMBER = "demo_release-1.4.2.dist-info/METADATA"
WHEEL_INFO_MEMBER = "demo_release-1.4.2.dist-info/WHEEL"
WHEEL_RECORD_MEMBER = "demo_release-1.4.2.dist-info/RECORD"
SDIST_PKGINFO_MEMBER = "demo-release-1.4.2/PKG-INFO"

WHEEL_CONTENT = (
    "Wheel-Version: 1.0\n"
    "Generator: license-release-review prototype drill\n"
    "Root-Is-Purelib: true\n"
    "Tag: py3-none-any\n"
)


def build_wheel() -> Path:
    target = ARCHIVE_DIR / "demo_release-1.4.2-py3-none-any.whl"
    metadata_text = (METADATA_DIR / "demo_release-1.4.2-wheel.METADATA").read_text(encoding="utf-8")
    record_text = (
        f"{WHEEL_METADATA_MEMBER},,\n"
        f"{WHEEL_INFO_MEMBER},,\n"
        f"{WHEEL_RECORD_MEMBER},,\n"
    )
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(WHEEL_METADATA_MEMBER, metadata_text)
        archive.writestr(WHEEL_INFO_MEMBER, WHEEL_CONTENT)
        archive.writestr(WHEEL_RECORD_MEMBER, record_text)
    return target


def build_sdist() -> Path:
    target = ARCHIVE_DIR / "demo-release-1.4.2.tar.gz"
    pkginfo_text = (METADATA_DIR / "demo-release-1.4.2-sdist.PKG-INFO").read_text(encoding="utf-8")
    with tarfile.open(target, "w:gz") as archive:
        directory_info = tarfile.TarInfo("demo-release-1.4.2/")
        directory_info.type = tarfile.DIRTYPE
        directory_info.mode = 0o755
        archive.addfile(directory_info)
        info = tarfile.TarInfo(SDIST_PKGINFO_MEMBER)
        info.size = len(pkginfo_text.encode("utf-8"))
        info.mode = 0o644
        with __import__("io").BytesIO(pkginfo_text.encode("utf-8")) as stream:
            archive.addfile(info, stream)
    return target


def main() -> int:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    wheel = build_wheel()
    sdist = build_sdist()
    print(f"wrote {wheel}")
    print(f"wrote {sdist}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
