from __future__ import annotations

import json
from pathlib import Path

import pytest

from piptools.provenance import (
    RECEIPT_PREFIX,
    SourceDecl,
    _lock_hashes_by_project,
    receipt_line,
    source_paths,
    verify_lock,
)

from .constants import MINIMAL_WHEELS_PATH

pytestmark = pytest.mark.usefixtures("tmp_path_cwd")


@pytest.fixture(autouse=True)
def _local_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("PIP_TOOLS_CACHE_DIR", str(tmp_path / "prov-cache"))


def _compile_with_provenance(runner, *args: str) -> None:
    (Path("requirements.in")).write_text(
        "small-fake-with-deps\n"
        "small-fake-a==0.1\n"
        'small-fake-multi-arch==0.1 ; python_version < "3.0"\n'
    )
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
            *args,
            "requirements.in",
        ]
    )


def test_provenance_records_two_roots_and_inapplicable_marker(runner):
    _compile_with_provenance(runner)

    lock_text = Path("requirements.txt").read_text()
    assert RECEIPT_PREFIX in lock_text
    assert "small-fake-multi-arch" not in lock_text
    assert Path("requirements.txt.provenance.json").exists()

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    assert record["format"] == 1
    # Both active roots are source declarations; the marker-less indirect pin
    # is supported through a real dependency edge instead of an invented root.
    assert record["sources"]["small-fake-a"][0]["declaration"] == "small-fake-a==0.1"
    assert record["sources"]["small-fake-with-deps"][0]["origin"].startswith(
        "-r requirements.in"
    )
    assert record["edges"]["small-fake-a"][0]["parent"] == "small-fake-with-deps"
    assert record["candidates"]["small-fake-a"]["candidate_urls"]

    # The inapplicable marker is recorded as such, never as adopted support.
    not_applicable = record["not_applicable"]["small-fake-multi-arch"]
    assert not_applicable[0]["active"] is False
    assert not_applicable[0]["markers"] == 'python_version < "3.0"'
    assert not_applicable[0]["declaration"] == "small-fake-multi-arch==0.1"


def test_verify_reports_source_paths_for_every_emitted_pin(runner):
    _compile_with_provenance(runner)

    report = verify_lock("requirements.txt")
    assert report["ok"] is True
    assert report["receipt"] == "requirements.txt.provenance.json"

    for project in ("small-fake-a", "small-fake-with-deps"):
        item = report["items"][project]
        assert item["recorded"] is True
        assert item["has_source_path"] is True
        assert item["paths"]
        for path in item["paths"]:
            assert path["declaration"]["origin"].startswith("-r requirements.in")

    assert report["not_applicable_roots"] == [
        {
            "declaration": "small-fake-multi-arch==0.1",
            "markers": 'python_version < "3.0"',
            "origin": "-r requirements.in (line 3)",
            "path": str(Path("requirements.in").resolve()),
            "reason": "marker did not match this environment",
        }
    ]


def test_verify_reports_missing_original_input(runner):
    _compile_with_provenance(runner)
    Path("requirements.in").unlink()

    report = verify_lock("requirements.txt")
    assert report["ok"] is False
    assert report["mismatches"] == []
    missing = {item["kind"]: item for item in report["missing"]}
    assert "source" in missing
    assert missing["source"]["reason"] == "source declaration file is missing"
    assert missing["source"]["path"].endswith("requirements.in")


def test_verify_detects_changed_pin(runner):
    _compile_with_provenance(runner)
    Path("requirements.txt").write_text(
        Path("requirements.txt")
        .read_text()
        .replace("small-fake-a==0.1", "small-fake-a==0.2")
    )

    report = verify_lock("requirements.txt")
    assert report["ok"] is False
    assert report["mismatches"][0]["reason"] == (
        "lock item does not match the recorded pin"
    )


def test_verify_cli_exit_codes_and_json(runner):
    _compile_with_provenance(runner)
    out = runner.pip_compile(["--verify-provenance"])
    report = json.loads(out.stdout)
    assert report["ok"] is True

    Path("requirements.txt").write_text(
        Path("requirements.txt")
        .read_text()
        .replace("small-fake-a==0.1", "small-fake-a==0.2")
    )
    runner.pip_compile(["--verify-provenance"], expect_exit_code=2)


def test_comment_only_prior_lock_has_no_receipt(runner):
    Path("requirements.in").write_text("small-fake-with-deps\n")
    Path("requirements.txt").write_text(
        "#\n# an old lock with only comments\n#\n"
    )

    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    assert record["prior_lock"] == {
        "status": "absent",
        "path": "requirements.txt",
    }


def test_dry_run_does_not_write_provenance(runner):
    Path("requirements.in").write_text("small-fake-a==0.1\n")
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
            "--dry-run",
        ]
    )
    assert not Path("requirements.txt.provenance.json").exists()


def test_prior_lock_without_receipt_is_not_adopted(runner):
    Path("requirements.in").write_text("small-fake-with-deps\n")
    Path("requirements.txt").write_text("small-fake-a==0.1\n")

    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    prior = record["prior_lock"]
    assert prior["status"] == "unverified"
    assert prior["receipt"] is None
    assert prior["not_adopted"] == ["small-fake-a"]
    assert prior["verified_pins"] == []


def test_custom_provenance_file_is_referenced_by_receipt(runner):
    _compile_with_provenance(runner, "--provenance-file", "record.json")

    lock_text = Path("requirements.txt").read_text()
    assert receipt_line("record.json") in lock_text
    assert Path("record.json").exists()
    assert not Path("requirements.txt.provenance.json").exists()

    report = verify_lock("requirements.txt")
    assert report["ok"] is True
    assert report["receipt"] == "record.json"


def test_custom_provenance_file_requires_name_for_stdout(runner):
    Path("requirements.in").write_text("small-fake-a==0.1\n")
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--output-file",
            "-",
            "--provenance",
            "requirements.in",
        ],
        expect_exit_code=2,
    )


def test_source_paths_walk_edges_without_inventing_sources():
    sources = {
        "transitive": [
            {
                "declaration": "transitive==1.0",
                "origin": "-r requirements.in (line 1)",
                "path": "/tmp/requirements.in",
                "constraint": False,
                "active": True,
                "markers": None,
            }
        ]
    }
    edges = {
        "leaf": [
            {
                "parent": "transitive",
                "parent_version": "1.0",
                "requirement": "leaf>=1",
                "markers": None,
                "applicable": True,
            }
        ]
    }
    paths = source_paths("leaf", edges, sources)
    assert len(paths) == 1
    assert paths[0]["declaration"]["declaration"] == "transitive==1.0"
    assert paths[0]["via"][0]["parent"] == "transitive"

    # An inapplicable edge cannot support a pin.
    edges["leaf"][0]["applicable"] = False
    assert source_paths("leaf", edges, sources) == []


def test_legacy_resolver_writes_provenance(runner, monkeypatch):
    monkeypatch.setenv("PIP_TOOLS_RESOLVER", "legacy")
    _compile_with_provenance(runner)

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    assert record["edges"]["small-fake-a"][0]["parent"] == "small-fake-with-deps"
    assert record["not_applicable"]["small-fake-multi-arch"][0]["active"] is False

    report = verify_lock("requirements.txt")
    assert report["ok"] is True
    assert report["items"]["small-fake-a"]["has_source_path"] is True


def test_prior_lock_chain_is_verified_when_receipt_matches(runner):
    Path("requirements.in").write_text("small-fake-with-deps\n")
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )
    # Overwrite the lock with an older but still valid pin, keeping its
    # receipt, so the next compile can verify the previous decision.
    Path("requirements.txt").write_text(
        Path("requirements.txt")
        .read_text()
        .replace("small-fake-a==0.1", "small-fake-a==0.1")
    )
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    prior = record["prior_lock"]
    assert prior["status"] == "verified"
    assert prior["verified_pins"] == ["small-fake-a", "small-fake-with-deps"]
    assert prior["not_adopted"] == []
    assert prior["source_paths"]["small-fake-a"]


def test_prior_lock_that_changed_is_not_adopted(runner):
    Path("requirements.in").write_text("small-fake-with-deps\n")
    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )
    lock = Path("requirements.txt")
    lock.write_text(lock.read_text().replace("small-fake-a==0.1", "small-fake-a==0.2"))

    runner.pip_compile(
        [
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            "--no-emit-options",
            "--provenance",
        ]
    )

    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    prior = record["prior_lock"]
    assert prior["status"] == "verified"
    assert "small-fake-a" in prior["not_adopted"]
    assert prior["verified_pins"] == ["small-fake-with-deps"]


def test_inapplicable_declaration_is_never_counted_as_support():
    decl = SourceDecl(
        declaration="only-old-python==1.0",
        origin="-r requirements.in (line 1)",
        path="/tmp/requirements.in",
        constraint=False,
        active=False,
        markers='python_version < "3.0"',
    )
    sources = {"only-old-python": [decl.as_dict()]}
    assert source_paths("only-old-python", {}, sources)
    assert not any(
        path["declaration"]["active"]
        for path in source_paths("only-old-python", {}, sources)
    )


def test_verify_rejects_unknown_record_format(runner):
    _compile_with_provenance(runner)
    record = json.loads(Path("requirements.txt.provenance.json").read_text())
    record["format"] = 99
    Path("requirements.txt.provenance.json").write_text(json.dumps(record))

    report = verify_lock("requirements.txt")
    assert report["ok"] is False
    assert "record format" in report["mismatches"][0]["reason"]


def test_lock_hashes_by_project_ignores_comments_and_annotations(tmp_path):
    lock = tmp_path / "requirements.txt"
    lock.write_text(
        "small-fake-a==0.1 \\\n"
        "    --hash=sha256:abc\n"
        "    # via -r requirements.in\n"
        "\n"
        "small-fake-b==0.2\n"
    )
    assert _lock_hashes_by_project(lock) == {"small-fake-a": ["sha256:abc"]}
