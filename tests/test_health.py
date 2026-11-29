import json

import flask
import pytest
from cachelib.simple import SimpleCache
import flask_session
from flask_session.health import (
    HealthReport,
    SessionHealthError,
    SessionHealthStage,
    SessionStorageHealth,
    check_session_storage,
    register_health_command,
)


class SwitchableCache(SimpleCache):
    """In-memory cache whose write and delete paths can be failed on demand."""

    def __init__(self):
        super().__init__(default_timeout=300)
        self.fail_writes = False
        self.fail_clears = False

    def set(self, key, value, timeout=None):
        if self.fail_writes:
            return False
        return super().set(key, value, timeout)

    def delete(self, key):
        if self.fail_clears:
            return False
        return super().delete(key)


@pytest.fixture()
def health_app():
    cache = SwitchableCache()
    app = flask.Flask(__name__)
    app.secret_key = "health-test-secret"
    app.config.update(
        {
            "SESSION_TYPE": "cachelib",
            "SESSION_CACHELIB": cache,
            "SESSION_PERMANENT": False,
            "SESSION_SERIALIZATION_FORMAT": "json",
        }
    )
    flask_session.Session(app)
    return app, cache


def stored_keys(cache):
    return list(cache._cache)


def test_healthy_storage_produces_write_clear_evidence(health_app):
    app, cache = health_app

    report = SessionStorageHealth(app, probe_id="probe-fixed").check()

    assert report.ok is True
    assert report.failed_stage is None
    assert report.client_writable is True
    assert report.record_created is True
    assert [step.stage for step in report.steps] == [
        SessionHealthStage.READ,
        SessionHealthStage.WRITE,
        SessionHealthStage.VERIFY,
        SessionHealthStage.CLEAR,
        SessionHealthStage.CLEANUP,
    ]
    assert all(step.ok for step in report.steps)
    assert report.cleanup.ok is True
    # The probe created and then removed its own record.
    assert stored_keys(cache) == []


def test_probe_identity_is_unique_per_run(health_app):
    app, _ = health_app

    first = SessionStorageHealth(app).check()
    second = SessionStorageHealth(app).check()

    assert first.probe_id != second.probe_id
    assert first.store_id != second.store_id


def test_write_unavailable_keeps_write_stage(health_app):
    app, cache = health_app
    cache.fail_writes = True

    report = SessionStorageHealth(app).check()

    assert report.ok is False
    assert report.failed_stage is SessionHealthStage.WRITE
    assert report.read_step_ok is True
    assert report.client_writable is False
    assert report.cleanup.ok is not False
    assert stored_keys(cache) == []


def test_clear_failure_keeps_clear_stage_and_leftover(health_app):
    app, cache = health_app
    cache.fail_clears = True

    report = SessionStorageHealth(app).check()

    assert report.ok is False
    assert report.failed_stage is SessionHealthStage.CLEAR
    assert report.client_writable is False
    assert report.cleanup.ok is False
    assert report.cleanup.leftover_store_ids == [report.store_id]
    assert cache.get(report.store_id) is not None


def test_cleanup_after_recovery_removes_leftover(health_app):
    app, cache = health_app
    cache.fail_clears = True
    failed = SessionStorageHealth(app).check()
    assert failed.cleanup.ok is False

    cache.fail_clears = False
    cleanup = SessionStorageHealth(app).cleanup(failed)
    recovery = SessionStorageHealth(app).check_recovery()

    assert cleanup.ok is True
    assert cache.get(failed.store_id) is None
    assert recovery.ok is True
    assert recovery.client_writable is True
    assert recovery.mode == SessionHealthStage.RECOVERY.value


def test_read_only_check_does_not_write(health_app):
    app, cache = health_app

    report = SessionStorageHealth(app).check_read_only()

    assert report.ok is True
    assert report.client_writable is False
    assert report.record_created is False
    assert [step.stage for step in report.steps] == [SessionHealthStage.READ]
    assert stored_keys(cache) == []


def test_read_failure_keeps_read_stage(health_app, monkeypatch):
    app, _ = health_app
    interface = app.session_interface

    def broken_read(store_id):
        raise ConnectionError("storage read refused")

    monkeypatch.setattr(interface, "_retrieve_session_data", broken_read)

    report = SessionStorageHealth(app).check()

    assert report.ok is False
    assert report.failed_stage is SessionHealthStage.READ
    assert "ConnectionError" in report.error
    assert report.cleanup.attempted is False


def test_unsupported_interface_is_reported_not_crashed():
    app = flask.Flask(__name__)
    app.secret_key = "no-server-side-session"

    report = SessionStorageHealth(app).check()

    assert report.ok is False
    assert report.failed_stage is SessionHealthStage.READ
    assert "session interface" in report.error


def test_raise_for_status_carries_stage(health_app):
    app, cache = health_app
    cache.fail_writes = True

    report = SessionStorageHealth(app).check()
    with pytest.raises(SessionHealthError) as raised:
        report.raise_for_status()

    assert raised.value.report is report
    assert raised.value.report.failed_stage is SessionHealthStage.WRITE


def test_report_serializes_to_json(health_app):
    app, _ = health_app

    payload = json.loads(json.dumps(SessionStorageHealth(app).check().as_dict()))

    assert payload["ok"] is True
    assert payload["failed_stage"] is None
    assert [step["stage"] for step in payload["steps"]][-1] == "cleanup"


def test_check_session_storage_helper(health_app):
    app, _ = health_app

    assert check_session_storage(app).ok is True
    assert check_session_storage(app, read_only=True).mode == "read_only"
    assert (
        check_session_storage(app, recovery=True).mode
        == SessionHealthStage.RECOVERY.value
    )


def test_cli_command_emits_json_and_exit_codes(health_app):
    app, cache = health_app
    register_health_command(app)
    runner = app.test_cli_runner()

    result = runner.invoke(args=["session_health"])
    assert result.exit_code == 0
    assert json.loads(result.output)["ok"] is True

    cache.fail_writes = True
    result = runner.invoke(args=["session_health"])
    assert result.exit_code == 1
    assert json.loads(result.output)["failed_stage"] == "write"


def test_cli_read_only_flag(health_app):
    app, _ = health_app
    register_health_command(app)

    result = app.test_cli_runner().invoke(args=["session_health", "--read-only"])

    assert result.exit_code == 0
    assert json.loads(result.output)["mode"] == "read_only"


def test_register_is_idempotent(health_app):
    app, _ = health_app
    register_health_command(app)
    register_health_command(app)

    commands = [name for name in app.cli.commands if name == "session_health"]
    assert commands == ["session_health"]


def test_signed_cookie_probe_works(health_app):
    app, cache = health_app
    app.config["SESSION_USE_SIGNER"] = True
    with pytest.warns(DeprecationWarning):
        flask_session.Session(app)

    report = SessionStorageHealth(app).check()

    assert report.ok is True
    assert report.client_writable is True
    assert stored_keys(cache) == []


def test_exception_after_write_is_still_cleaned_up(health_app):
    app, cache = health_app
    interface = app.session_interface
    original = interface._upsert_session

    def flaky_upsert(lifetime, session, store_id):
        original(lifetime, session, store_id)
        raise RuntimeError("storage acknowledged then failed")

    interface._upsert_session = flaky_upsert
    report = SessionStorageHealth(app).check()

    assert report.ok is False
    assert report.failed_stage is SessionHealthStage.WRITE
    assert report.cleanup.ok is True
    assert stored_keys(cache) == []


def test_health_report_shape_is_stable(health_app):
    app, _ = health_app
    report = SessionStorageHealth(app).check()

    assert isinstance(report, HealthReport)
    keys = set(report.as_dict())
    assert keys == {
        "ok",
        "mode",
        "failed_stage",
        "error",
        "probe_id",
        "store_id",
        "record_created",
        "client_writable",
        "steps",
        "cleanup",
    }
