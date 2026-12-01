"""Credential plumbing for authenticated-index Safety scans.

The Safety scan may target package indexes that carry HTTP basic-auth
credentials in their URL.  Those credentials must be preserved *inside* the
pipenv process (in the argv it builds, the temporary requirements file it
writes, and the result object the scanner returns) while everything that is
echoed back to the operator or a shared CI log — public command line, error
messages and summaries — must show only the configured index *names*, never
the username/password/token.

Two indexes on the same host are used throughout so the diagnostics can be
proven to distinguish them by name rather than collapsing on the hostname.
"""

from __future__ import annotations

import os
import subprocess
from unittest import mock

import pytest

from pipenv.routines import scan

SECRET_USER = "ci-deploy"
SECRET_PASS = "S3cr3t-Token-9001"
API_KEY = "pyup-livekey-7788"

INDEX_A = {
    "name": "corp-primary",
    "url": f"https://{SECRET_USER}:{SECRET_PASS}@index.corp.example.com/simple",
    "verify_ssl": True,
}
INDEX_B = {
    "name": "corp-secondary",
    "url": f"https://{SECRET_USER}:{SECRET_PASS}@index.corp.example.com/secondary/simple",
    "verify_ssl": True,
}


class _Sources:
    def __init__(self, sources):
        self._sources = sources

    def pipfile_sources(self, expand_vars=True):
        return list(self._sources)


class FakeProject:
    """Minimal stand-in exposing only what the scan routine touches."""

    def __init__(self, sources):
        self.sources = _Sources(sources)
        self.lockfile = mock.Mock(exists=True)
        self.settings = mock.Mock()
        s = mock.Mock()
        s.is_quiet.return_value = True
        s.PIPENV_PYUP_API_KEY = None
        self.s = s


# --- credential collection -------------------------------------------------


def test_collect_index_credentials_preserves_inprocess_secrets():
    project = FakeProject([INDEX_A, INDEX_B])

    credentials = scan.collect_index_credentials(project)

    assert [entry.name for entry in credentials] == ["corp-primary", "corp-secondary"]
    for entry in credentials:
        assert entry.username == SECRET_USER
        assert entry.password == SECRET_PASS
        assert SECRET_PASS in entry.url
        assert entry.host == "index.corp.example.com"


def test_collect_index_credentials_skips_unauthenticated_and_bad_sources():
    project = FakeProject(
        [
            {"name": "public", "url": "https://pypi.org/simple"},
            INDEX_A,
            {"name": "broken", "url": None},
        ]
    )

    credentials = scan.collect_index_credentials(project)

    assert [entry.name for entry in credentials] == ["corp-primary"]


# --- redaction boundary ----------------------------------------------------


def test_redacted_command_keeps_names_but_drops_every_secret():
    credentials = scan.collect_index_credentials(FakeProject([INDEX_A, INDEX_B]))
    cmd = [
        "python", "-m", "safety",
        f"--key={API_KEY}", "scan",
        f"--index-url={INDEX_A['url']}",
        f"--extra-index-url={INDEX_B['url']}",
        "--file", "/tmp/pipenv_safety_x.txt",
    ]

    public = scan.build_redacted_command(cmd, credentials, extra_secrets=[API_KEY])

    joined = " ".join(public)
    assert SECRET_PASS not in joined
    assert SECRET_USER not in joined
    assert API_KEY not in joined
    # Length/shape of the argv is preserved for useful diagnostics.
    assert len(public) == len(cmd)
    # Both same-host indexes remain distinguishable by their configured names.
    assert any("corp-primary" in token for token in public)
    assert any("corp-secondary" in token for token in public)


def test_redacted_text_strips_secrets_from_arbitrary_scanner_output():
    raw = (
        f"failed to authenticate {SECRET_USER}:{SECRET_PASS} against "
        f"{INDEX_B['url']} (key {API_KEY})"
    )

    cleaned = scan.redact_text(raw, [SECRET_PASS, SECRET_USER, API_KEY])

    assert SECRET_PASS not in cleaned
    assert SECRET_USER not in cleaned
    assert API_KEY not in cleaned


def test_redaction_handles_encoded_passwords_without_corrupting_flags():
    encoded_sources = [
        {
            "name": "primary",
            "url": "https://svc:p%40ss%21@same.host/simple",
        },
        {
            "name": "secondary",
            "url": "https://svc:p%40ss%21@same.host/replica/simple",
        },
    ]
    credentials = scan.collect_index_credentials(FakeProject(encoded_sources))

    cmd = ["safety", f"--index-url={encoded_sources[1]['url']}", "--exit-code"]
    public = scan.build_redacted_command(cmd, credentials)

    joined = " ".join(public)
    # Both the decoded and percent-encoded password are gone.
    assert "p@ss!" not in joined
    assert "p%40ss%21" not in joined
    # The CLI flag itself survives — only its credentialed value is replaced.
    assert "--index-url=<index:secondary>" in joined
    assert "--exit-code" in joined

    raw_output = "auth failed for https://svc:p%40ss%21@same.host/simple"
    cleaned = scan.redact_text(
        raw_output, [], index_credentials=credentials
    )
    assert "p%40ss%21" not in cleaned
    assert "<index:primary>" in cleaned


def test_redaction_strips_auth_from_unrelated_urls():
    credentials = scan.collect_index_credentials(FakeProject([INDEX_A]))
    cleaned = scan.redact_text(
        "proxy https://joe:hunter2@proxy.example.net/mirror",
        [],
        index_credentials=credentials,
    )
    assert "hunter2" not in cleaned
    assert "joe" not in cleaned
    assert "proxy.example.net" in cleaned


# --- requirements file -----------------------------------------------------


def test_requirements_file_carries_credentials_and_is_removed(tmp_path):
    credentials = scan.collect_index_credentials(FakeProject([INDEX_A, INDEX_B]))
    path = scan.create_temp_requirements_file(
        "requests==2.32.0\n", index_credentials=credentials
    )

    try:
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        assert SECRET_PASS in body
        assert SECRET_USER in body
        assert "index.corp.example.com" in body
        assert "requests==2.32.0" in body
    finally:
        os.unlink(path)


# --- process boundary: success / launch failure / partial -----------------


def test_run_safety_process_success_returns_raw_result(tmp_path, monkeypatch):
    payload = (
        '{"report_meta": {"vulnerabilities_found": 0, '
        '"index": "' + INDEX_A["url"] + '"}, "vulnerabilities": []}'
    )
    recorded = {}

    def fake_run(args, **kwargs):
        recorded["args"] = list(args)
        return subprocess.CompletedProcess(args, 0, payload, "")

    monkeypatch.setattr(scan.subprocess, "run", fake_run)
    cmd = ["python", "-m", "safety", f"--key={API_KEY}"]

    result = scan.run_safety_process(cmd)

    assert result.launched is True
    assert result.returncode == 0
    assert result.stdout == payload
    assert recorded["args"] == cmd
    # In-process object still holds the authenticated argv / output.
    assert API_KEY in " ".join(result.command)


def test_run_safety_process_launch_failure(tmp_path, monkeypatch):
    def boom(args, **kwargs):
        raise FileNotFoundError(2, "no such executable")

    monkeypatch.setattr(scan.subprocess, "run", boom)
    cmd = ["python", "-m", "safety", f"--key={API_KEY}"]

    result = scan.run_safety_process(cmd)

    assert result.launched is False
    assert result.returncode is None
    assert result.stdout == ""
    assert "no such executable" in result.launch_error


def test_run_safety_process_partial_results_are_captured(tmp_path, monkeypatch):
    partial = '{"vulnerabilities": [{"package_name": "requests"}], "truncated": true}'

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args, 64, partial, "timeout warning")

    monkeypatch.setattr(scan.subprocess, "run", fake_run)
    result = scan.run_safety_process(["safety", f"--key={API_KEY}"])

    assert result.launched is True
    assert result.returncode == 64
    assert "requests" in result.stdout
    assert result.stderr == "timeout warning"


def test_diagnostics_summary_never_leaks_secrets(tmp_path):
    credentials = scan.collect_index_credentials(FakeProject([INDEX_A, INDEX_B]))
    cmd = ["python", "-m", "safety", f"--key={API_KEY}", f"--url={INDEX_A['url']}"]
    result = scan.SafetyScanResult(
        command=cmd,
        launched=True,
        returncode=1,
        stdout=f"output mentions {SECRET_PASS}",
        stderr=f"error for {INDEX_B['url']}",
        launch_error="",
    )

    diagnostics = scan.build_scan_diagnostics(
        result, credentials, ["/tmp/pipenv_safety_req.txt"], extra_secrets=[API_KEY]
    )
    summary = diagnostics.public_summary()

    assert SECRET_PASS not in summary
    assert SECRET_USER not in summary
    assert API_KEY not in summary
    assert "corp-primary" in summary
    assert "corp-secondary" in summary
    assert "pipenv_safety_req" in summary
    assert diagnostics.scan_started is True
    # The raw, in-process command still carries credentials.
    assert API_KEY in " ".join(diagnostics.raw_result.command)


# --- end-to-end do_scan keeps the boundary --------------------------------


def _patch_scan_boilerplate(monkeypatch, project, tmp_path, runner):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests==2.32.0\n")
    monkeypatch.setattr(scan, "run_pep508_check", lambda *a, **k: {})
    monkeypatch.setattr(scan, "check_pep508_requirements", lambda *a, **k: None)
    monkeypatch.setattr(
        scan,
        "get_requirements",
        lambda *a, **k: mock.Mock(stdout="requests==2.32.0\n"),
    )
    monkeypatch.setattr(scan, "is_safety_installed", lambda *a, **k: True)
    monkeypatch.setattr(scan, "project_python", lambda *a, **k: "python")

    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = list(args)
        # The requirements file must still exist while the scanner runs.
        file_flag = "--file"
        if file_flag in args:
            req_path = args[args.index(file_flag) + 1]
            captured["req_path"] = req_path
            with open(req_path, encoding="utf-8") as fh:
                captured["req_body"] = fh.read()
        return runner(args)

    monkeypatch.setattr(scan.subprocess, "run", fake_run)
    return captured


@pytest.mark.parametrize("quiet", [True, False])
def test_do_scan_success_keeps_inprocess_auth_hides_public(
    monkeypatch, tmp_path, capsys, quiet
):
    project = FakeProject([INDEX_A, INDEX_B])
    payload = ('{"report_meta": {"vulnerabilities_found": 0}, '
               '"vulnerabilities": []}')

    def runner(args):
        return subprocess.CompletedProcess(args, 0, payload, "")

    captured = _patch_scan_boilerplate(monkeypatch, project, tmp_path, runner)

    with pytest.raises(SystemExit) as exc:
        scan.do_scan(project, system=True, quiet=quiet, key=API_KEY, legacy_mode=True)

    assert exc.value.code == 0
    # In-process argv retains the live key.
    assert any(API_KEY in token for token in captured["args"])
    # The temporary requirements file carried authenticated index URLs.
    assert SECRET_PASS in captured["req_body"]
    assert "corp-primary" in captured["req_body"]
    # ... and is gone after the routine exits.
    assert not os.path.exists(captured["req_path"])

    out_err = capsys.readouterr()
    public = out_err.out + out_err.err
    assert SECRET_PASS not in public
    assert SECRET_USER not in public
    assert API_KEY not in public


def test_do_scan_launch_failure_reports_names_not_secrets(
    monkeypatch, tmp_path, capsys
):
    project = FakeProject([INDEX_A, INDEX_B])

    def runner(args):
        raise FileNotFoundError(2, f"cannot exec safety using {API_KEY}")

    captured = _patch_scan_boilerplate(monkeypatch, project, tmp_path, runner)

    with pytest.raises(SystemExit) as exc:
        scan.do_scan(project, system=True, quiet=False, key=API_KEY, legacy_mode=True)

    assert exc.value.code == 1
    public = capsys.readouterr().err
    assert API_KEY not in public
    assert SECRET_PASS not in public
    assert "corp-primary" in public
    assert "corp-secondary" in public
    assert not os.path.exists(captured["req_path"])


def test_do_scan_partial_result_redacts_output_and_cleans_files(
    monkeypatch, tmp_path, capsys
):
    project = FakeProject([INDEX_A, INDEX_B])
    partial = (
        '{"vulnerabilities": [{"package_name": "requests"}], '
        f'"note": "auth {SECRET_PASS}"}}'
    )

    def runner(args):
        return subprocess.CompletedProcess(args, 64, partial, f"warn {API_KEY}")

    captured = _patch_scan_boilerplate(monkeypatch, project, tmp_path, runner)

    with pytest.raises(SystemExit) as exc:
        scan.do_scan(project, system=True, quiet=False, key=API_KEY, legacy_mode=True)

    assert exc.value.code == 64
    captured_io = capsys.readouterr()
    public = captured_io.out + captured_io.err
    assert SECRET_PASS not in public
    assert API_KEY not in public
    assert not os.path.exists(captured["req_path"])
