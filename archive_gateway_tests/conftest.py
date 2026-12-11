from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from archive_gateway.build_data import build  # noqa: E402


@pytest.fixture(scope="session")
def data_dir(tmp_path_factory) -> Path:
    directory = tmp_path_factory.mktemp("archive-data")
    build(directory, large_mb=2, small_count=24, small_kb=4)
    return directory


@pytest.fixture()
def gateway_state(data_dir):
    from archive_gateway.state import build_state

    return build_state(
        data_dir,
        large_quota=3,
        small_quota=8,
        acquire_timeout=2.0,
    )


@pytest.fixture()
def test_client(data_dir):
    from litestar.testing import AsyncTestClient

    from archive_gateway.app import create_app

    application = create_app(data_dir=str(data_dir), large_quota=3, small_quota=8)
    return AsyncTestClient(app=application)
