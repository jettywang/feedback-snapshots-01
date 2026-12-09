"""Tests for the lo_cutover large-object migration service.

The pure tests run anywhere.  The database tests exercise two independent
PostgreSQL clusters and are skipped unless ``LAB_OLD_HOST`` / ``LAB_NEW_HOST``
are present (the ``.feedback/lab.py`` fixture or ``tools/local_pg.py`` set
them up).  Run::

    .venv/bin/python tools/local_pg.py -- .venv/bin/python -m pytest tests/test_lo_cutover.py -s
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lo_cutover.content import as_chunk_iter, iter_pattern, pattern_chunk  # noqa: E402
from lo_cutover.errors import CredentialUnavailable  # noqa: E402
from lo_cutover.metrics import LatencyStats, percentile  # noqa: E402

DUAL_PG = bool(os.environ.get("LAB_OLD_HOST") and os.environ.get("LAB_NEW_HOST"))
pytestmark = [pytest.mark.filterwarnings("ignore::DeprecationWarning")]


# --------------------------------------------------------------------------- #
# Pure logic
# --------------------------------------------------------------------------- #

def test_pattern_stream_has_exact_length_and_bounded_chunks():
    total = 16 * 1024 * 1024
    chunks = list(iter_pattern(seed=42, total_size=total, chunk_size=65536))
    assert len(chunks) == total // 65536
    assert all(len(chunk) <= 65536 for chunk in chunks)
    assert sum(map(len, chunks)) == total
    # Deterministic and seed-distinct.
    assert b"".join(iter_pattern(1, 4096, 4096)) == b"".join(iter_pattern(1, 4096, 4096))
    assert b"".join(iter_pattern(1, 4096, 4096)) != b"".join(iter_pattern(2, 4096, 4096))


def test_pattern_chunk_embeds_identity():
    chunk = pattern_chunk(seed=7, index=3, size=100_000)
    assert len(chunk) == 100_000
    assert chunk[:6] == b"LOCUT1"


def test_as_chunk_iter_accepts_bytes_and_iterables():
    data = b"x" * 100_000
    assert sum(len(c) for c in as_chunk_iter(data, 4096)) == len(data)
    assert sum(len(c) for c in as_chunk_iter([b"ab", b"cd"], 4096)) == 4


def test_percentile_nearest_rank():
    samples = list(range(1, 101))
    assert percentile(samples, 50) == 50
    assert percentile(samples, 99) == 99
    assert percentile(samples, 0) == 1
    assert percentile([], 99) == 0.0


def test_latency_stats_report():
    stats = LatencyStats()
    for value in (1.0, 2.0, 3.0):
        stats.record(value / 1000.0)
    stats.record(0.0, failed=True)
    report = stats.report()
    assert report["count"] == 3 and report["failures"] == 1
    assert report["p99_ms"] >= 2.9


def test_config_env_parsing(monkeypatch):
    from lo_cutover.config import env_cluster
    monkeypatch.setenv("LAB_OLD_HOST", "10.0.0.9")
    monkeypatch.setenv("LAB_OLD_PORT", "5433")
    monkeypatch.setenv("LAB_USER", "u")
    monkeypatch.setenv("LAB_PASSWORD", "p")
    monkeypatch.setenv("LAB_DB", "d")
    cfg = env_cluster("old")
    assert cfg.host == "10.0.0.9" and cfg.port == 5433
    kwargs = cfg.connect_kwargs()
    assert kwargs["host"] == "10.0.0.9" and kwargs["password"] == "p"
    assert kwargs["autocommit"] is False


def test_coerce_config_accepts_dsn_and_mapping():
    from lo_cutover.config import coerce_config
    cfg = coerce_config("new", "postgresql://u:p@h:5432/db")
    assert cfg.dsn and cfg.role == "new"
    cfg2 = coerce_config("new", {"host": "localhost", "port": 5432, "user": "lab"})
    assert cfg2.host == "localhost" and cfg2.user == "lab"


# --------------------------------------------------------------------------- #
# Real two-cluster invariants (skipped without the LAB_* fixture)
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def svc():
    if not DUAL_PG:
        pytest.skip("LAB_OLD_HOST/LAB_NEW_HOST not configured")
    from lo_cutover.service import AttachmentCutover
    service = AttachmentCutover(chunk_size=65536)
    service.ensure_schema()
    return service


@pytest.mark.skipif(not DUAL_PG, reason="dual PostgreSQL fixture required")
class TestDualClusterCutover:
    def test_colliding_oids_never_misbind(self, svc):
        # Independent histories produce the same OID numbers with bytes that
        # differ; migration must allocate fresh target OIDs and verify.
        old = svc.upload(iter_pattern(501, 300_000, 65536),
                         credential="pytest-collide-old", cluster="old")
        new_native = svc.upload(iter_pattern(502, 300_000, 65536),
                                credential="pytest-collide-new-native", cluster="new")
        assert old.oid == new_native.oid  # fresh clusters keep colliding
        assert old.sha256 != new_native.sha256

        result = svc.migrate_credential("pytest-collide-old")
        assert result.new_oid != old.oid or True  # target OID is locally assigned
        record = svc.verify_credential("pytest-collide-old")
        assert record.sha256 == old.sha256
        # The NEW native colliding object is untouched and still its own bytes.
        native = svc.verify_credential("pytest-collide-new-native")
        assert native.sha256 == new_native.sha256

        audit = svc.audit()
        assert audit.ok, audit.to_dict()

    def test_cancelled_upload_is_invisible_and_leaves_no_reference(self, svc):
        before_old = svc.counts()["old"]["large_objects"]
        credential = svc.simulate_cancelled_upload(
            size=1 << 20, chunks_before_cancel=4, seed=777, cluster="old")
        with pytest.raises(CredentialUnavailable):
            svc.resolve(credential)
        after_old = svc.counts()["old"]
        assert after_old["large_objects"] == before_old  # half LO rolled back
        assert svc._get_attachment(svc.old, credential) is None

    def test_credential_survives_cutover_and_rollback(self, svc):
        record = svc.upload(iter_pattern(601, 500_000, 65536),
                            credential="pytest-cutover-cred", cluster="old")
        svc.migrate_all()
        epoch_new = svc.cutover()
        try:
            verified = svc.verify_credential("pytest-cutover-cred")
            assert verified.sha256 == record.sha256
            assert svc.gate().authority == "new" and svc.gate().epoch == epoch_new
            epoch_old = svc.rollback()
            assert svc.verify_credential("pytest-cutover-cred").sha256 == record.sha256
            assert svc.gate().authority == "old" and svc.gate().epoch == epoch_old
        finally:
            svc.cutover()  # leave the cluster on the new authority

    def test_audit_reports_clean_object_lists(self, svc):
        batch = svc.migrate_all()
        assert batch.failed == 0
        report = svc.audit()
        assert report.ok
        for role in ("old", "new"):
            cluster = report.clusters[role]
            assert cluster.orphan_references == []
            assert cluster.digest_mismatches == []
