from __future__ import annotations

import json
import os
import typing as _t
from pathlib import Path

from piptools.scripts import review as review_cli

from .constants import MINIMAL_WHEELS_PATH


def _compile(
    runner,
    tmp_path: Path,
    *,
    app: str,
    source: str,
    trace: Path,
    constraints: tuple[tuple[str, str], ...] = (),
    config: Path | None = None,
    extra_args: tuple[str, ...] = (),
) -> tuple[Path, dict[str, _t.Any]]:
    app_dir = tmp_path / app
    app_dir.mkdir()
    (app_dir / "requirements.in").write_text(source)
    for name, content in constraints:
        (app_dir / name).write_text(content)
    output = app_dir / "requirements.txt"
    args = [
        "--review-application",
        app,
        "--review-trace",
        os.fspath(trace),
        "--cache-dir",
        os.fspath(tmp_path / "cache"),
        "--no-header",
        "--no-emit-options",
        "--no-annotate",
        "--no-index",
        "--find-links",
        MINIMAL_WHEELS_PATH.as_posix(),
        *extra_args,
    ]
    if config is not None:
        args.extend(["--config", os.fspath(config)])
    for name, _content in constraints:
        args.extend(["-c", os.fspath(app_dir / name)])
    args.extend(
        [
            os.fspath(app_dir / "requirements.in"),
            "--output-file",
            os.fspath(output),
        ]
    )
    runner.pip_compile(args)
    return output, json.loads(trace.read_text())


def _statuses(trace: dict[str, _t.Any]) -> dict[str, str]:
    return {
        declaration["name"]: declaration["effective"]["status"]
        for declaration in [*trace["declarations"], *trace["existing_pins"]]
    }


def _sample_pair(runner, tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    """Compile two apps with identical pin text but different constraint scope."""
    trace_a_path = tmp_path / "trace-a.json"
    trace_b_path = tmp_path / "trace-b.json"
    output_a, trace_a = _compile(
        runner,
        tmp_path,
        app="app-a",
        source="small-fake-with-deps\n",
        trace=trace_a_path,
    )
    output_b, _trace_b = _compile(
        runner,
        tmp_path,
        app="app-b",
        source="small-fake-with-deps\n",
        constraints=(("constraints.txt", "small-fake-a<0.2\n"),),
        trace=trace_b_path,
    )
    assert output_a.read_text() == output_b.read_text()
    assert trace_a["lock"]["sha256"] == json.loads(trace_b_path.read_text())["lock"][
        "sha256"
    ]
    constraints_path = tmp_path / "app-b" / "constraints.txt"
    return output_a, output_b, trace_a_path, trace_b_path, constraints_path


def test_identical_lock_text_with_different_effective_scope(runner, tmp_path):
    _out_a, _out_b, trace_a_path, trace_b_path, _constraints = _sample_pair(
        runner, tmp_path
    )
    trace_a = json.loads(trace_a_path.read_text())
    trace_b = json.loads(trace_b_path.read_text())

    assert _statuses(trace_a) == {"small-fake-with-deps": "applied-root"}
    statuses_b = _statuses(trace_b)
    assert statuses_b["small-fake-with-deps"] == "applied-root"
    assert statuses_b["small-fake-a"] == "applied"

    floor = next(
        declaration
        for declaration in trace_b["declarations"]
        if declaration["name"] == "small-fake-a"
    )
    entry = floor["entry_point"]
    assert entry["kind"] == "constraint-file"
    assert entry["entry"] == (
        f"command line --constraint {tmp_path / 'app-b' / 'constraints.txt'}"
    )
    assert entry["line"] == 1
    assert floor["effective"]["pin_used_declaration"] is True


def test_review_json_marks_only_one_application_covered(runner, tmp_path):
    _out_a, _out_b, trace_a_path, trace_b_path, constraints_path = _sample_pair(
        runner, tmp_path
    )
    result = runner.invoke(
        review_cli.cli,
        [
            "--trace",
            os.fspath(trace_a_path),
            "--trace",
            os.fspath(trace_b_path),
            "--json",
        ],
    )
    payload = json.loads(result.stdout)
    shared = payload["shared_constraints"]
    matching = [
        data
        for label, data in shared.items()
        if label.startswith(f"{constraints_path} sha256:")
    ]
    assert len(matching) == 1
    entry = matching[0]
    assert entry["applications_with_entry"] == ["app-b"]
    assert entry["applications_covered"] == ["app-b"]
    assert payload["identical_lock_text"] == ["app-a", "app-b"]


def test_review_text_reports_written_and_pin_digests(runner, tmp_path):
    _out_a, _out_b, trace_a_path, trace_b_path, _constraints = _sample_pair(
        runner, tmp_path
    )
    result = runner.invoke(
        review_cli.cli,
        ["--trace", os.fspath(trace_a_path), "--trace", os.fspath(trace_b_path)],
    )
    assert "written sha256:" in result.stdout
    assert "pins sha256:" in result.stdout
    assert "identical normalized pin text" in result.stdout
    assert "Effective scope" in result.stdout


def test_review_text_calls_out_verification_command(runner, tmp_path):
    _out_a, _out_b, trace_a_path, trace_b_path, _constraints = _sample_pair(
        runner, tmp_path
    )
    result = runner.invoke(
        review_cli.cli,
        ["--trace", os.fspath(trace_a_path), "--trace", os.fspath(trace_b_path)],
    )
    assert "identical pin text" in result.stdout
    assert "only app-b is actually covered" in result.stdout
    assert "verify app-a" in result.stdout
    assert "-c " in result.stdout
    assert "--review-trace" in result.stdout


def test_config_supplied_constraint_is_traceable(runner, tmp_path):
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "requirements.in").write_text("small-fake-with-deps\n")
    (app_dir / "constraints.txt").write_text("small-fake-a<0.2\n")
    config = app_dir / ".pip-tools.toml"
    config.write_text(
        '[tool.pip-tools]\n'
        f'constraint = [{json.dumps(os.fspath(app_dir / "constraints.txt"))}]\n'
    )
    trace = tmp_path / "trace.json"
    runner.pip_compile(
        [
            "--review-application",
            "app",
            "--review-trace",
            os.fspath(trace),
            "--config",
            os.fspath(config),
            "--cache-dir",
            os.fspath(tmp_path / "cache"),
            "--no-header",
            "--no-emit-options",
            "--no-annotate",
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            os.fspath(app_dir / "requirements.in"),
            "--output-file",
            os.fspath(app_dir / "requirements.txt"),
        ]
    )
    data = json.loads(trace.read_text())
    constraint = next(
        declaration
        for declaration in data["declarations"]
        if declaration["name"] == "small-fake-a"
    )
    assert constraint["entry_point"]["kind"] == "constraint-file"
    assert constraint["entry_point"]["config_key"] == "constraint"
    assert "config key 'constraint'" in constraint["entry_point"]["entry"]
    assert constraint["entry_point"]["config_file"] == os.fspath(config)
    assert data["compile_metadata"]["constraint_source"] == "config"


def test_marker_filtered_declaration_is_not_applied(runner, tmp_path):
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "requirements.in").write_text(
        'small-fake-b ; python_version < "3.0"\n'
    )
    trace = tmp_path / "trace.json"
    runner.pip_compile(
        [
            "--review-application",
            "app",
            "--review-trace",
            os.fspath(trace),
            "--cache-dir",
            os.fspath(tmp_path / "cache"),
            "--no-header",
            "--no-emit-options",
            "--no-annotate",
            "--no-index",
            "--find-links",
            MINIMAL_WHEELS_PATH.as_posix(),
            os.fspath(app_dir / "requirements.in"),
            "--output-file",
            os.fspath(app_dir / "requirements.txt"),
        ]
    )
    data = json.loads(trace.read_text())
    declaration = data["declarations"][0]
    assert declaration["condition"]["marker_matched"] is False
    assert declaration["effective"]["status"] == "inactive-condition"
    assert data["lock"]["pins"] == []


def test_review_sidecar_report_written(runner, tmp_path):
    trace = tmp_path / "trace.json"
    report = tmp_path / "review.txt"
    _compile(
        runner,
        tmp_path,
        app="app-a",
        source="small-fake-with-deps\n",
        trace=trace,
        extra_args=("--review-output", os.fspath(report)),
    )
    assert report.exists()
    assert "Effective scope" in report.read_text()


def test_review_fails_when_shared_constraint_covers_only_one(runner, tmp_path):
    _out_a, _out_b, trace_a_path, trace_b_path, _constraints = _sample_pair(
        runner, tmp_path
    )
    result = runner.invoke(
        review_cli.cli,
        [
            "--trace",
            os.fspath(trace_a_path),
            "--trace",
            os.fspath(trace_b_path),
            "--fail-on-uncovered",
        ],
        expect_exit_code=2,
    )
    assert "only app-b is actually covered" in result.stdout


SAMPLE_PAIR = Path(__file__).parent / "test_data" / "shared_constraint_pair"


def _compile_sample(
    runner, tmp_path: Path, app: str
) -> tuple[Path, Path, dict[str, _t.Any]]:
    app_dir = SAMPLE_PAIR / app
    output = tmp_path / f"{app}-requirements.txt"
    trace = tmp_path / f"{app}-trace.json"
    args = [
        "--review-application",
        f"sample-{app}",
        "--review-trace",
        os.fspath(trace),
        "--cache-dir",
        os.fspath(tmp_path / "cache"),
        "--no-header",
        "--no-emit-options",
        "--no-annotate",
        "--no-index",
        "--find-links",
        MINIMAL_WHEELS_PATH.as_posix(),
    ]
    if app == "app-b":
        args.extend(["-c", os.fspath(app_dir / "constraints.txt")])
        args.append(os.fspath(app_dir / "application.in"))
    else:
        config = tmp_path / "app-a.pip-tools.toml"
        config.write_text(
            "[tool.pip-tools]\n"
            f"constraint = [{json.dumps(os.fspath(app_dir / 'constraints.txt'))}]\n"
        )
        args.extend(["--config", os.fspath(config)])
        args.append(os.fspath(app_dir / "application.in"))
    args.extend(["--output-file", os.fspath(output)])
    runner.pip_compile(args)
    return output, trace, json.loads(trace.read_text())


def test_sample_pair_identical_text_but_separate_scope(runner, tmp_path):
    output_a, trace_a_path, trace_a = _compile_sample(runner, tmp_path, "app-a")
    output_b, trace_b_path, trace_b = _compile_sample(runner, tmp_path, "app-b")

    assert output_a.read_text() == output_b.read_text()
    assert trace_a["lock"]["sha256"] == trace_b["lock"]["sha256"]

    statuses_a = _statuses(trace_a)
    statuses_b = _statuses(trace_b)
    assert statuses_a["small-fake-b"] == "inert-no-pin"
    assert statuses_b["small-fake-a"] == "applied"
    assert "small-fake-a" not in statuses_a

    constraint_a = next(
        declaration
        for declaration in trace_a["declarations"]
        if declaration["name"] == "small-fake-b"
    )
    assert constraint_a["entry_point"]["config_key"] == "constraint"
    assert constraint_a["entry_point"]["config_file"] == os.fspath(
        tmp_path / "app-a.pip-tools.toml"
    )

    result = runner.invoke(
        review_cli.cli,
        [
            "--trace",
            os.fspath(trace_a_path),
            "--trace",
            os.fspath(trace_b_path),
            "--json",
        ],
    )
    payload = json.loads(result.stdout)
    assert payload["identical_lock_text"] == ["sample-app-a", "sample-app-b"]
    shared = payload["shared_constraints"]
    shared_entry = next(
        data
        for data in shared.values()
        if data["applications_with_entry"] == ["sample-app-b"]
    )
    assert shared_entry["applications_covered"] == ["sample-app-b"]
    assert shared_entry["applications_with_inert_entry"] == []

    # Same filename, different content: the two entries stay distinct.
    labels = [
        label for label in shared if "constraints.txt sha256:" in label
    ]
    assert len(labels) == 2
