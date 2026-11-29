"""Read-only checks for the offline Certbot forensic scanner."""
from __future__ import annotations

import datetime
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

from certbot._internal import storage

TOOL_DIR = Path(__file__).resolve().parents[6] / "tools" / "certbot_forensics"
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import fixtures  # noqa: E402  pylint: disable=wrong-import-position


def _load_scanner():
    path = TOOL_DIR / "certbot_forensics.py"
    spec = importlib.util.spec_from_file_location("certbot_forensics", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


scanner = _load_scanner()


def snapshot(root: Path) -> dict[str, tuple]:
    """Capture link text, target, mode, size and mtime for every entry."""
    state: dict[str, tuple] = {}
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = Path(base) / name
            info = os.lstat(path)
            target = os.readlink(path) if path.is_symlink() else ""
            state[str(path.relative_to(root))] = (
                info.st_mode,
                info.st_size,
                info.st_mtime_ns,
                target,
            )
    return state


@pytest.fixture()
def temp_tree(tmp_path: Path) -> Path:
    return tmp_path


def test_storage_interruption_stops_at_archive_write(temp_tree: Path) -> None:
    root = temp_tree / "storage"
    config = fixtures.storage_interruption(root)

    report = scanner.build_report(config)

    assert report.latest_complete == 1
    assert report.latest_archive == 2
    assert report.interrupted_write is True
    assert report.pending_deploy is False
    assert report.current_versions == {
        "cert": 1,
        "privkey": 1,
        "chain": 1,
        "fullchain": 1,
    }
    partial = next(c for c in report.candidates if c.version == 2)
    assert partial.complete is False
    assert partial.missing == ["privkey"]
    status = {row["step"]: row["status"] for row in report.evidence_status}
    assert status["archive candidate"] == "archive v2 partial (missing privkey)"
    assert status["deploy receipt"] == "absent"
    assert status["service loaded certificate"] == "not established by files"
    assert "interrupted archive write" in " ".join(report.findings)
    assert "archive v2 is partial" in scanner._conclusion(report)


def test_deploy_receipt_missing_stops_before_hook(temp_tree: Path) -> None:
    root = temp_tree / "receipt"
    config = fixtures.deploy_receipt_missing(root)

    report = scanner.build_report(config)

    assert report.latest_complete == 2
    assert report.interrupted_write is False
    assert report.pending_deploy is False
    status = {row["step"]: row["status"] for row in report.evidence_status}
    assert status["archive candidate"] == "archive v2 complete"
    assert status["live pointer"] == "live points at v2"
    assert status["deploy receipt"] == "absent"
    assert "No deploy receipt tied to this lineage" in scanner._conclusion(report)
    assert "running service" not in " ".join(report.findings)


def test_scan_does_not_change_links_or_files(temp_tree: Path) -> None:
    root = temp_tree / "untouched"
    config = fixtures.mixed_live_links(root)
    before = snapshot(root)

    scanner.build_report(config)
    scanner.build_report(config, log_files=[], receipt_files=[])
    after = snapshot(root)

    assert before == after
    # Mixed links must remain mixed, rather than being repaired by inspection.
    live = root / "live" / "example.com"
    assert os.readlink(live / "cert.pem").endswith("cert1.pem")
    assert os.readlink(live / "chain.pem").endswith("chain2.pem")


def test_normal_renewal_read_would_repair_the_evidence(temp_tree: Path) -> None:
    """Contrast: Certbot's renewal read path auto-deploys the pending version."""
    root = temp_tree / "would-repair"
    config = fixtures.mixed_live_links(root)
    before = snapshot(root)
    namespaces = type("N", (), {"config_dir": str(root)})()
    admitted = storage.RenewableCert(str(config), type("C", (), {"namespace": namespaces})())

    assert admitted.ensure_deployed() is False

    assert snapshot(root) != before
    live = root / "live" / "example.com"
    assert os.readlink(live / "cert.pem").endswith("cert2.pem")
    assert os.readlink(live / "privkey.pem").endswith("privkey2.pem")


def test_bound_receipt_is_kept_separate_from_service_proof(temp_tree: Path) -> None:
    root = temp_tree / "with-receipt"
    config = fixtures.deploy_receipt_missing(root)
    log = fixtures.write_certbot_log(
        root,
        "2026-11-21 10:00:00,000:INFO:certbot._internal.hooks:"
        "Running deploy-hook command: /usr/local/bin/reload-web\n"
        "2026-11-21 10:00:01,000:INFO:certbot._internal.hooks:"
        "Hook 'deploy-hook' ran with output:\n"
        f"  RENEWED_LINEAGE={root / 'live' / 'example.com'}\n",
    )

    report = scanner.build_report(config, log_files=[log])

    assert len(report.receipts) == 1
    receipt = report.receipts[0]
    assert receipt.lineage_match is True
    assert receipt.command == "/usr/local/bin/reload-web"
    assert receipt.exit_code == 0
    status = {row["step"]: row["status"] for row in report.evidence_status}
    assert status["deploy receipt"] == "1 bound receipt(s), exit 0"
    assert status["service loaded certificate"] == "not established by files"
    assert "not that the currently running service" in scanner._conclusion(report)


def test_unbound_receipt_is_flagged_not_used(temp_tree: Path) -> None:
    root = temp_tree / "unbound"
    config = fixtures.deploy_receipt_missing(root)
    receipt = fixtures.write_receipt(
        root,
        "2026-11-21T10:00:00Z deploy reload exit=0\nowner: another-lineage\n",
    )

    report = scanner.build_report(config, receipt_files=[receipt])

    assert len(report.receipts) == 1
    assert report.receipts[0].lineage_match is False
    status = {row["step"]: row["status"] for row in report.evidence_status}
    assert status["deploy receipt"] == "receipt exists but is not tied to this lineage"
    assert "treat it as unbound" in " ".join(report.findings)


def test_json_output_and_alias_redaction(
    temp_tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = temp_tree / "redacted"
    config = fixtures.deploy_receipt_missing(root)

    exit_code = scanner.main(
        ["--config", str(config), "--format", "json", "--alias", f"CONF={root}"]
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert str(root) not in output
    assert "<CONF>" in output
    payload = json.loads(output)
    assert payload["name"] == "example.com"
    assert payload["latest_complete"] == 2


def test_discover_logs_prefers_newest(temp_tree: Path) -> None:
    root = temp_tree / "logs-tree"
    config = fixtures.deploy_receipt_missing(root)
    logs = root / "logs"
    logs.mkdir()
    old = logs / "letsencrypt.log.1"
    new = logs / "letsencrypt.log"
    old.write_text("old\n", encoding="utf-8")
    new.write_text("new\n", encoding="utf-8")
    os.utime(old, ns=(1_000_000_000, 1_000_000_000))
    os.utime(
        new,
        ns=(
            int(datetime.datetime(2026, 11, 22, tzinfo=datetime.timezone.utc).timestamp() * 1e9),
        )
        * 2,
    )

    found = scanner.discover_logs(config, None)

    assert found[0] == new


def test_missing_required_key_is_an_error(temp_tree: Path) -> None:
    root = temp_tree / "broken"
    config = fixtures.deploy_receipt_missing(root)
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            next(line for line in config.read_text(encoding="utf-8").splitlines()
                 if line.startswith("fullchain = ")),
            "",
        ),
        encoding="utf-8",
    )

    with pytest.raises(scanner.ScanError, match="fullchain"):
        scanner.build_report(config)


def test_real_certbot_testdata_certificate_is_parsed(temp_tree: Path) -> None:
    """A real Certbot test cert should yield serial/validity metadata."""
    root = temp_tree / "real-cert"
    fixtures._version_tree(root, "example.com", 1)  # pylint: disable=protected-access
    source = (
        Path(__file__).resolve().parents[3]
        / "tests"
        / "testdata"
        / "cert-san_512.pem"
    )
    assert source.is_file()
    for kind in fixtures.KINDS:
        target = root / "archive" / "example.com" / f"{kind}1.pem"
        if kind == "cert":
            target.write_bytes(source.read_bytes())
    config = fixtures.write_renewal_conf(root, "example.com")

    report = scanner.build_report(config)

    cert = next(c for c in report.candidates if c.version == 1).files["cert"]
    assert cert.serial == "1337"
    assert cert.not_after == "2014-12-18T22:34:45Z"
    assert cert.not_before == "2014-12-11T22:34:45Z"
