#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Prepare the offline preservation-manifest fixtures used by the
# packageurl.contrib.source_records acceptance tests and demo.
#
# The script is stdlib-only and deterministic: it builds two same-version
# local artifacts (an sdist and a wheel for mirror-demo 1.2.3), one extra
# preserved file whose digest disagrees with its record summary, and a
# manifest.json whose digests are computed from the generated files.
#
# Run from the repository root:
#   .venv/bin/python etc/scripts/prepare_provenance_fixtures.py

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "data" / "provenance"
ARTIFACT_DIR = FIXTURE_DIR / "artifacts"

PACKAGE = "mirror-demo"
VERSION = "1.2.3"

SDIST_NAME = f"{PACKAGE}-{VERSION}.tar.gz"
WHEEL_NAME = f"{PACKAGE.replace('-', '_')}-{VERSION}-py3-none-any.whl"
CONFLICT_NAME = f"{PACKAGE}-{VERSION}-conflict.tar.gz"
MISSING_NAME = f"{PACKAGE}-{VERSION}-missing.tar.gz"

SDIST_URL = (
    "https://files.pythonhosted.org/packages/84/d8/"
    "451842a5496844bb5c7634b231a2e4caf0d867d2e25f09b840d3b07f3d4b/"
    f"{PACKAGE.replace('-', '_')}-{VERSION}.tar.gz"
)
WHEEL_URL = (
    "https://files.pythonhosted.org/packages/11/22/"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    f"{WHEEL_NAME}"
)
PAGE_URL = f"https://pypi.org/project/{PACKAGE}/{VERSION}/"
MISSING_URL = (
    "https://files.pythonhosted.org/packages/33/44/"
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/"
    f"{PACKAGE.replace('-', '_')}-{VERSION}.tar.gz"
)
CONFLICT_URL = (
    "https://files.pythonhosted.org/packages/99/88/"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"
    f"{PACKAGE.replace('-', '_')}-{VERSION}.tar.gz"
)

PKG_INFO = f"""Metadata-Version: 2.1
Name: {PACKAGE}
Version: {VERSION}
Summary: Offline preservation fixture for packageurl-python source records
Home-page: https://pypi.org/project/{PACKAGE}/{VERSION}/
Author: Mirror Preservation Lab
License: MIT
"""

INIT_PY = f'"""Local mirror fixture package {PACKAGE} {VERSION}."""\n\n__version__ = "{VERSION}"\n'

WHEEL_METADATA = PKG_INFO + "Classifier: Programming Language :: Python :: 3\n"

WHEEL_METADATA_FILE = (
    f"{PACKAGE.replace('-', '_')}-{VERSION}.dist-info/METADATA",
    WHEEL_METADATA.encode("utf-8"),
)
WHEEL_WHEEL_FILE = (
    f"{PACKAGE.replace('-', '_')}-{VERSION}.dist-info/WHEEL",
    b"Wheel-Version: 1.0\n"
    b"Generator: prepare_provenance_fixtures.py\n"
    b"Root-Is-Purelib: true\n"
    b"Tag: py3-none-any\n",
)
INIT_FILE = (f"{PACKAGE.replace('-', '_')}/__init__.py", INIT_PY.encode("utf-8"))

CONFLICT_PKG_INFO = f"""Metadata-Version: 2.1
Name: {PACKAGE}
Version: {VERSION}
Summary: Divergent preserved copy (digest conflict fixture)
Home-page: https://pypi.org/project/{PACKAGE}/{VERSION}/
Author: Mirror Preservation Lab
License: MIT
Note: This bytes differ from the summary recorded for download dl-conflict-005.
"""

CONFLICT_CHANGES = (
    f"{PACKAGE}-{VERSION}/CHANGES.txt",
    f"1.2.3 (mirror preserved copy)\n- Divergent bytes kept for digest-conflict exercise.\n".encode(
        "utf-8"
    ),
)


def build_tar_gz(path: Path, members: list[tuple[str, bytes]]) -> None:
    """Build a deterministic gzip-compressed tar archive."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for arcname, data in members:
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as handle:
        with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=0) as gzip_handle:
            gzip_handle.write(buffer.getvalue())


def build_wheel(path: Path, members: list[tuple[str, bytes]]) -> None:
    """Build a deterministic zip-based wheel."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for arcname, data in members:
            info = zipfile.ZipInfo(filename=arcname, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o644 & 0xFFFF) << 16
            archive.writestr(info, data)


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def main() -> None:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)

    sdist_path = ARTIFACT_DIR / SDIST_NAME
    wheel_path = ARTIFACT_DIR / WHEEL_NAME
    conflict_path = ARTIFACT_DIR / CONFLICT_NAME

    build_tar_gz(
        sdist_path,
        [
            (f"{PACKAGE}-{VERSION}/PKG-INFO", PKG_INFO.encode("utf-8")),
            (f"{PACKAGE}-{VERSION}/{INIT_FILE[0]}", INIT_FILE[1]),
        ],
    )
    build_wheel(
        wheel_path,
        [
            INIT_FILE,
            WHEEL_METADATA_FILE,
            WHEEL_WHEEL_FILE,
        ],
    )
    build_tar_gz(
        conflict_path,
        [
            (f"{PACKAGE}-{VERSION}/PKG-INFO", CONFLICT_PKG_INFO.encode("utf-8")),
            CONFLICT_CHANGES,
            (f"{PACKAGE}-{VERSION}/{INIT_FILE[0]}", INIT_FILE[1]),
        ],
    )

    digest_sdist, size_sdist = sha256_file(sdist_path)
    digest_wheel, size_wheel = sha256_file(wheel_path)
    digest_conflict, size_conflict = sha256_file(conflict_path)
    digest_missing = hashlib.sha256(b"mirror-demo-1.2.3-missing-record").hexdigest()

    manifest = {
        "manifest_id": "internal-mirror-preservation-58244",
        "title": "内网镜像保全清单：来源记录接口验收样例",
        "description": (
            "两条同版本本地制品（sdist 与 wheel）的正常下载记录、一条值班补录说明页、"
            "一条缺件下载记录和一条摘要冲突下载记录；所有 URL 经现有 url2purl 转换后"
            "指向同一坐标 pkg:pypi/mirror-demo@1.2.3。"
        ),
        "expected_coordinate": "pkg:pypi/mirror-demo@1.2.3",
        "records": [
            {
                "record_id": "dl-sdist-001",
                "kind": "download",
                "url": SDIST_URL,
                "source": "internal-mirror/requests",
                "observed_at": "2026-11-30T10:15:00+08:00",
                "request": {
                    "method": "GET",
                    "status": 200,
                    "content_length": size_sdist,
                    "mirror_host": "pypi-mirror.internal.example",
                },
                "digest": {"algorithm": "sha256", "value": digest_sdist},
                "artifact_path": f"artifacts/{SDIST_NAME}",
                "note": "正常下载（sdist）：随附摘要与手上制品一致，可支持制品认定。",
            },
            {
                "record_id": "dl-wheel-002",
                "kind": "download",
                "url": WHEEL_URL,
                "source": "internal-mirror/requests",
                "observed_at": "2026-11-30T10:16:00+08:00",
                "request": {
                    "method": "GET",
                    "status": 200,
                    "content_length": size_wheel,
                    "mirror_host": "pypi-mirror.internal.example",
                },
                "digest": {"algorithm": "sha256", "value": digest_wheel},
                "artifact_path": f"artifacts/{WHEEL_NAME}",
                "note": "同版本第二个本地制品（wheel）：摘要一致，可支持制品认定。",
            },
            {
                "record_id": "page-pypi-003",
                "kind": "description_page",
                "url": PAGE_URL,
                "source": "duty-officer-notes",
                "observed_at": "2026-11-30T11:02:00+08:00",
                "title": f"{PACKAGE} {VERSION} · PyPI",
                "note": "值班人员补录的包说明页（导航入口）；只有页面观察，没有本地制品。",
            },
            {
                "record_id": "dl-missing-004",
                "kind": "download",
                "url": MISSING_URL,
                "source": "internal-mirror/requests",
                "observed_at": "2026-11-30T12:05:00+08:00",
                "request": {
                    "method": "GET",
                    "status": 200,
                    "content_length": None,
                    "mirror_host": "pypi-mirror.internal.example",
                },
                "digest": {"algorithm": "sha256", "value": digest_missing},
                "artifact_path": f"artifacts/{MISSING_NAME}",
                "note": "清单含下载请求与随附摘要，但保全目录中缺少对应制品（缺件下载）。",
            },
            {
                "record_id": "dl-conflict-005",
                "kind": "download",
                "url": CONFLICT_URL,
                "source": "internal-mirror/requests",
                "observed_at": "2026-11-30T12:20:00+08:00",
                "request": {
                    "method": "GET",
                    "status": 200,
                    "content_length": size_conflict,
                    "mirror_host": "pypi-mirror.internal.example",
                },
                "digest": {"algorithm": "sha256", "value": digest_sdist},
                "artifact_path": f"artifacts/{CONFLICT_NAME}",
                "note": "另一条下载记录：随附摘要与实际文件摘要不同（摘要冲突），来源仍保留。",
            },
        ],
    }

    manifest_path = FIXTURE_DIR / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(f"wrote {manifest_path}")
    for name, digest, size in (
        (SDIST_NAME, digest_sdist, size_sdist),
        (WHEEL_NAME, digest_wheel, size_wheel),
        (CONFLICT_NAME, digest_conflict, size_conflict),
    ):
        print(f"  artifacts/{name}  sha256={digest}  bytes={size}")


if __name__ == "__main__":
    main()
