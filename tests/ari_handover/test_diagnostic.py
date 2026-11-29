"""Regression tests for the offline ARI handover diagnostic."""
from __future__ import annotations

import datetime

import pytest

from diagnostics.ari_handover.report import render_json, render_markdown
from diagnostics.ari_handover.scenarios import (
    HANDOVER_WINDOW,
    OLD_WINDOW,
    T0,
    V1,
    V2,
    V3,
    fmt_date,
    run_scenario,
)

UTC = datetime.timezone.utc


@pytest.fixture(scope="module")
def scenario():
    return run_scenario()


def decision(scenario, label: str):
    matches = [d for d in scenario.decisions if d.label == label]
    assert len(matches) == 1, f"expected one {label!r} decision"
    return matches[0]


def test_first_two_console_suggestions_share_date_but_not_cert(scenario):
    first = decision(scenario, "first-console-warning")
    second = decision(scenario, "second-console-warning")

    assert first.effective_date == fmt_date(OLD_WINDOW[0])
    assert second.effective_date == fmt_date(HANDOVER_WINDOW[0])
    assert first.effective_date == second.effective_date == "2026-12-15"

    # The first came from the live v1 cert; the second already came from the
    # archived v2 cert while /live still served v1.
    assert first.consulted_cert_id == f"v1@{V1.fingerprint()[:16]}"
    assert second.consulted_cert_id == f"v2@{V2.fingerprint()[:16]}"
    assert first.live_cert_id == second.live_cert_id
    assert first.ari_call.cert_id != second.ari_call.cert_id
    assert second.live_cert_id != second.ari_call.cert_id


def test_handover_then_live_matches_new_cert(scenario):
    after = decision(scenario, "live-switched-to-new")
    assert after.live_cert_id == f"v2@{V2.fingerprint()[:16]}"
    assert after.consulted_cert_id == after.live_cert_id
    assert after.ari_call is None  # cache still fresh at 12:00:03
    assert after.due is False


def test_newest_archive_cert_is_read_even_when_not_live(scenario):
    pending = decision(scenario, "newest-archive-refetch")
    assert pending.live_cert_id == f"v2@{V2.fingerprint()[:16]}"
    assert pending.consulted_cert_id == f"v3@{V3.fingerprint()[:16]}"
    assert pending.consulted_cert_id == f"v3@{V3.fingerprint()[:16]}"
    assert pending.ari_call.requested_url.endswith(V3.cert_key())


def test_unreadable_live_is_reported_not_guessed(scenario):
    unreadable = decision(scenario, "live-unreadable")
    assert unreadable.live_cert_id == "unreadable"
    assert unreadable.ari_call is None
    assert unreadable.due is False
    assert any("deployed certificate identity is unconfirmed" in item
               for item in scenario.unconfirmed)


def test_old_cert_suggestion_is_attributed_to_old_cert_after_switch(scenario):
    due = decision(scenario, "old-cert-due")
    assert due.live_cert_id == f"v1@{V1.fingerprint()[:16]}"
    assert due.consulted_cert_id == f"v1@{V1.fingerprint()[:16]}"
    assert due.consulted_cert_id == f"v1@{V1.fingerprint()[:16]}"
    assert due.ari_call.requested_url.endswith(V1.cert_key())
    assert due.effective_date == "2026-12-15"
    assert due.due is True


def test_local_computation_keeps_its_own_date(scenario):
    local = decision(scenario, "default-local-rule")
    assert local.ari_call is not None
    assert local.ari_call.suggested_time is None
    assert local.effective_date == local.local_default_date == "2027-01-09"
    assert local.effective_date != "2026-12-15"
    assert "local lifetime calculation" in local.basis


def test_cache_hit_has_no_ca_request_and_no_invented_ari_date(scenario):
    cached = decision(scenario, "cache-skip-local-fallback")
    assert cached.ari_call is None
    assert cached.cache_before["ari_retry_after"] == "2026-11-30T13:00:00"
    assert cached.effective_date == cached.local_default_date
    assert any("no CA request was made" in item for item in scenario.unconfirmed)


def test_report_renders_both_dates_and_unconfirmed_section(scenario):
    markdown = render_markdown(scenario)
    parsed = render_json(scenario)

    assert "## Renewal decisions" in markdown
    assert "## Unconfirmed evidence" in markdown
    assert "2026-12-15" in markdown and "2027-01-09" in markdown
    assert "first-console-warning" in markdown
    assert "Attribution of the two same-day suggestions" in markdown
    assert '"unconfirmed"' in parsed


def test_fixed_clock_is_really_fixed(scenario):
    assert scenario.checkpoints[0].at == T0
    assert all(c.at >= T0 for c in scenario.checkpoints)
