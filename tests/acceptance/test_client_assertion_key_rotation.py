"""Server-side acceptance: rotating client-assertion signing keys.

These checks drive the real token endpoint (``/o/token/``) the way a client
would, rather than calling the assertion helper directly, so what is proven is
the server's end-to-end behavior: an application is authenticated by an RFC 7523
client assertion only when the signature verifies against key material the
application has registered at that instant.

Two internal applications, ``app-a`` and ``app-b``, rotate on the same schedule:

1. Each publishes an initial key. ``app-a`` registers it inline
   (``client_jwks``); ``app-b`` publishes it remotely (``client_jwks_uri``), read
   through an in-memory fetcher.
2. Each publishes an approved replacement while the old key is still registered,
   so an overlap window exists in which either key authenticates.
3. The overlap closes -- inline material at the next assertion, remote material
   when the cached set's lifetime ends -- and only the replacement authenticates.

Every check reports the application identity, the key source the server used and
the virtual-clock instant, and names the local test key consumed. A single
application's initial and replacement keys carry different JOSE ``kid`` labels
(so a replacement is an unfamiliar ``kid``), while both applications use the
*same* labels: two applications therefore publish keys under the same name. The
identity check proves the server attributes an assertion to the application that
registered the verifying key, not merely to one sharing a label, which is why
the report tracks ``TestKey.local_id``.

Time is virtual (see :class:`tests.acceptance.key_rotation.VirtualClock`), so the
window boundaries -- the cached-set timeout for remote material and the
``CLIENT_ASSERTION_JWKS_REFETCH_INTERVAL_SECONDS`` rate limit after a failed
re-read -- are crossed exactly, not by sleeping.
"""

import json

import pytest
from django.core.cache import cache
from django.urls import reverse

from oauth2_provider.models import get_access_token_model, get_application_model

from .key_rotation import (
    KeyRegistry,
    RemoteJwksController,
    RotationReport,
    VirtualClock,
    assert_check,
    backoff_armed,
    cached_jwks_document,
    perform_check,
    refetch_marker_held,
)


Application = get_application_model()
AccessToken = get_access_token_model()

AUDIENCE = "http://testserver" + reverse("oauth2_provider:token")
APP_B_URI = "https://app-b.internal.example.com/jwks.json"

# One shared pair of JOSE kid labels for both applications. Within an
# application, the replacement's label differs from the retiring key's, so the
# replacement is an unknown kid and triggers the server's re-read.
INITIAL_KID = "client-assertion-signing-v1"
REPLACEMENT_KID = "client-assertion-signing-v2"

WINDOW_SECONDS = 3600  # agreed cache lifetime of a remote signing-key set
REFETCH_INTERVAL_SECONDS = 60  # rate limit on a forced re-read after unknown kid
BACKOFF_SECONDS = 60  # how long a failed read is not retried


@pytest.fixture(autouse=True)
def _cache_isolation():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def oauth2_settings_override(oauth2_settings):
    oauth2_settings.CLIENT_ASSERTION_JWKS_CACHE_TIMEOUT = WINDOW_SECONDS
    oauth2_settings.CLIENT_ASSERTION_JWKS_REFETCH_INTERVAL_SECONDS = REFETCH_INTERVAL_SECONDS
    oauth2_settings.CLIENT_ASSERTION_JWKS_FAILURE_BACKOFF_SECONDS = BACKOFF_SECONDS
    return oauth2_settings


@pytest.fixture
def registry():
    keys = KeyRegistry()
    keys.generate("app-a/initial", owner="app-a", kid=INITIAL_KID)
    keys.generate("app-a/replacement", owner="app-a", kid=REPLACEMENT_KID)
    keys.generate("app-b/initial", owner="app-b", kid=INITIAL_KID)
    keys.generate("app-b/replacement", owner="app-b", kid=REPLACEMENT_KID)
    return keys


@pytest.fixture
def app_a(registry):
    """Inline-material application; cutover is the next save."""
    return Application.objects.create(
        name="Internal A",
        client_id="internal-app-a",
        client_type=Application.CLIENT_CONFIDENTIAL,
        authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        token_endpoint_auth_method=Application.TOKEN_AUTH_METHOD_PRIVATE_KEY_JWT,
        client_jwks=json.dumps(registry.document("app-a/initial")),
    )


@pytest.fixture
def app_b():
    """Remote-material application; cutover is the cached set's lifetime."""
    return Application.objects.create(
        name="Internal B",
        client_id="internal-app-b",
        client_type=Application.CLIENT_CONFIDENTIAL,
        authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        token_endpoint_auth_method=Application.TOKEN_AUTH_METHOD_PRIVATE_KEY_JWT,
        client_jwks_uri=APP_B_URI,
    )


@pytest.fixture
def controller_b(app_b, registry, oauth2_settings_override):
    controller = RemoteJwksController(APP_B_URI)
    controller.publish(registry.document("app-b/initial"))
    # The settings wrapper records the assignment and restores it on teardown.
    oauth2_settings_override.CLIENT_ASSERTION_JWKS_FETCHER = controller.fetcher_class
    return controller


def check(
    client,
    report,
    registry,
    clock,
    *,
    checkpoint,
    application,
    label,
    key,
    controller=None,
    accepted,
    consumed,
    source,
    outcome,
):
    """Present one assertion, then assert its identity, source, time and key."""
    result = perform_check(
        client,
        report=report,
        registry=registry,
        clock=clock,
        checkpoint=checkpoint,
        application=application,
        application_label=label,
        key=key,
        audience=AUDIENCE,
        controller=controller,
    )
    assert result.at == clock.now
    assert result.application_label == label
    assert_check(result, accepted=accepted, key_id=consumed, observed_source=source, outcome=outcome)
    return result


# ---------------------------------------------------------------------------
# The three acceptance timelines
# ---------------------------------------------------------------------------


@pytest.mark.django_db(databases="__all__")
def test_approved_old_key_works_through_the_window_then_only_the_replacement_authenticates(
    client, registry, app_a, app_b, controller_b, monkeypatch, capsys
):
    clock = VirtualClock(monkeypatch)
    report = RotationReport()
    initial_a, replacement_a = registry.get("app-a/initial"), registry.get("app-a/replacement")
    initial_b, replacement_b = registry.get("app-b/initial"), registry.get("app-b/replacement")

    # --- Before rotation: one key per application. ------------------------------
    # app-a is inline; app-b's first assertion is a cold read of its jwks_uri.
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="before",
        application=app_a,
        label="app-a",
        key=initial_a,
        accepted=True,
        consumed=initial_a.local_id,
        source="inline",
        outcome="accepted-inline",
    )
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="before",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {initial_b.local_id}
    assert [event.ok for event in controller_b.events] == [True]

    # Both publish the replacement while the old key is still registered: the
    # agreed overlap window.
    app_a.client_jwks = json.dumps(registry.document(initial_a.local_id, replacement_a.local_id))
    app_a.save(update_fields=["client_jwks"])
    controller_b.publish(registry.document(initial_b.local_id, replacement_b.local_id))

    # --- Overlap open: the old key still authenticates. -------------------------
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-open",
        application=app_a,
        label="app-a",
        key=initial_a,
        accepted=True,
        consumed=initial_a.local_id,
        source="inline",
        outcome="accepted-inline",
    )
    # app-b's cached set still holds only the initial key, so its assertion is
    # served from cache and consumes the old key: the window is still open, and
    # the server need not have observed the republished document yet.
    clock.advance(10)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-open",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {initial_b.local_id}

    # The replacement authenticates on both sides. For app-b its unknown kid
    # forces one rate-limited re-read, which publishes both keys.
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-open",
        application=app_a,
        label="app-a",
        key=replacement_a,
        accepted=True,
        consumed=replacement_a.local_id,
        source="inline",
        outcome="accepted-inline",
    )
    clock.advance(10)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-open",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=True,
        consumed=replacement_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {
        initial_b.local_id,
        replacement_b.local_id,
    }

    # --- Overlap closed: only the replacement authenticates. --------------------
    # app-a is cut over by withdrawing the retiring key from inline material.
    app_a.client_jwks = json.dumps(registry.document(replacement_a.local_id))
    app_a.save(update_fields=["client_jwks"])
    # app-b is cut over by republishing without the old key; the server keeps
    # using its cached set until that set's own lifetime ends.
    controller_b.publish(registry.document(replacement_b.local_id))

    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-closed",
        application=app_a,
        label="app-a",
        key=initial_a,
        accepted=False,
        consumed=None,
        source="inline",
        outcome="rejected",
    )
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-closed",
        application=app_a,
        label="app-a",
        key=replacement_a,
        accepted=True,
        consumed=replacement_a.local_id,
        source="inline",
        outcome="accepted-inline",
    )

    # The cached set still holds the old key, so it works until its lifetime ends.
    clock.advance(WINDOW_SECONDS - 16)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-closed",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )

    # Past the lifetime the set is re-read: the old key is gone and refused, and
    # only the replacement authenticates.
    clock.advance(17)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-closed",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=False,
        consumed=None,
        source="uri-fetch",
        outcome="rejected",
    )
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="overlap-closed",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=True,
        consumed=replacement_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {replacement_b.local_id}

    # --- Assertions over the whole report. --------------------------------------
    # Every accepted check consumed exactly the key it presented.
    for row in report.accepted_rows():
        assert row.consumed_key_id == row.key_id, row.describe()
    # The old key authenticated inside the window and was refused once it closed.
    old_a = [row for row in report.rows if row.key_id == initial_a.local_id]
    assert [row.accepted for row in old_a] == [True, True, False], report.table()
    old_b = [row for row in report.rows if row.key_id == initial_b.local_id]
    assert [row.accepted for row in old_b] == [True, True, True, False], report.table()
    # Once the cached window has closed, only the replacement authenticates.
    after_window = [row for row in report.rows if row.application_label == "app-b" and row.at >= clock.now]
    assert {row.consumed_key_id for row in after_window if row.accepted} == {"app-b/replacement"}
    assert not any(row.key_id == "app-b/initial" and row.accepted for row in after_window)
    # Every consumed key is named in the rendered report, one row per check.
    table = report.table()
    assert len(report.rows) == len(table.splitlines()) - 2
    for row in report.accepted_rows():
        assert f"| {row.consumed_key_id}" in table, row.describe()

    with capsys.disabled():
        print()
        print(report.table())


@pytest.mark.django_db(databases="__all__")
def test_same_kid_across_applications_is_distinguished_by_key_identity(
    client, registry, app_a, app_b, controller_b, monkeypatch, capsys
):
    """Two applications publish keys under the same kid; key identity still splits them."""
    clock = VirtualClock(monkeypatch)
    report = RotationReport()
    initial_a, initial_b = registry.get("app-a/initial"), registry.get("app-b/initial")

    result_b = check(
        client,
        report,
        registry,
        clock,
        checkpoint="identity",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )
    result_a = check(
        client,
        report,
        registry,
        clock,
        checkpoint="identity",
        application=app_a,
        label="app-a",
        key=initial_a,
        accepted=True,
        consumed=initial_a.local_id,
        source="inline",
        outcome="accepted-inline",
    )

    assert initial_a.kid == initial_b.kid == INITIAL_KID
    assert initial_a.jwk.thumbprint() != initial_b.jwk.thumbprint()
    assert result_a.kid == result_b.kid
    assert report.consumed_key_ids() == [initial_b.local_id, initial_a.local_id]
    # The credential each assertion obtained is owned by the application it
    # authenticated, not by the one sharing the key label.
    assert AccessToken.objects.get(token=result_a.access_token).application_id == app_a.pk
    assert AccessToken.objects.get(token=result_b.access_token).application_id == app_b.pk

    # Naming app-b while signing with app-a's key does not authenticate as
    # app-b: same kid, signature-valid elsewhere, but not app-b's registered key.
    impostor = check(
        client,
        report,
        registry,
        clock,
        checkpoint="identity",
        application=app_b,
        label="app-b",
        key=initial_a,
        controller=controller_b,
        accepted=False,
        consumed=None,
        source="uri-cache",
        outcome="rejected",
    )
    assert impostor.kid == INITIAL_KID
    assert impostor.client_id == "internal-app-b"

    with capsys.disabled():
        print()
        print(report.table())


@pytest.mark.django_db(databases="__all__")
def test_failed_remote_read_distinguishes_valid_cache_from_needs_attention(
    client, registry, app_b, controller_b, monkeypatch, capsys
):
    """One failed read: a still-window cached key works; a missing key needs a human."""
    clock = VirtualClock(monkeypatch)
    report = RotationReport()
    initial_b, replacement_b = registry.get("app-b/initial"), registry.get("app-b/replacement")

    check(
        client,
        report,
        registry,
        clock,
        checkpoint="warm",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {initial_b.local_id}

    # Publish the replacement, then make the next re-read fail.
    controller_b.publish(registry.document(initial_b.local_id, replacement_b.local_id))
    controller_b.fail_next_reads(1, message="upstream jwks host timed out")

    # (a) The old key is in the cache and still in effect: the single failed read
    # must not reject it. This is the still-valid window.
    clock.advance(10)
    still_valid = check(
        client,
        report,
        registry,
        clock,
        checkpoint="read-failed",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )
    # A known kid on a warm cache does not read at all.
    assert [event.ok for event in controller_b.events] == [True]

    # (b) A key the cache does not hold forces a re-read, which fails. The cached
    # set cannot verify it, so this needs an operator, unlike (a).
    clock.advance(10)
    needs_human = check(
        client,
        report,
        registry,
        clock,
        checkpoint="read-failed",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=False,
        consumed=None,
        source="uri-fetch-failed",
        outcome="needs-attention",
    )
    assert [event.ok for event in controller_b.events] == [True, False]
    assert backoff_armed(APP_B_URI)
    assert needs_human.outcome != still_valid.outcome
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {initial_b.local_id}

    # (c) The same single failed read, seen from the still-valid old key: it
    # falls back to the cache and keeps working. So one failed read is
    # classified by the material it leaves in effect, not by the failure alone.
    clock.advance(1)
    falls_back = check(
        client,
        report,
        registry,
        clock,
        checkpoint="read-failed",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )
    assert falls_back.accepted and needs_human.outcome == "needs-attention"
    # No further read: the failure backoff is armed, and the cached key works.
    assert [event.ok for event in controller_b.events] == [True, False]

    # --- Recovery: the read succeeds again and the replacement authenticates. ---
    clock.advance(BACKOFF_SECONDS + 1)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="recovered",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=True,
        consumed=replacement_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )
    assert [event.ok for event in controller_b.events] == [True, False, True]
    assert not backoff_armed(APP_B_URI)
    assert registry.ids_in_document(cached_jwks_document(APP_B_URI)) == {
        initial_b.local_id,
        replacement_b.local_id,
    }

    with capsys.disabled():
        print()
        print(report.table())


@pytest.mark.django_db(databases="__all__")
def test_refetch_rate_limit_still_serves_the_cached_window_then_recovers(
    client, registry, app_b, controller_b, monkeypatch, capsys
):
    """An open refetch interval is a valid window that closes by itself, not an error."""
    clock = VirtualClock(monkeypatch)
    report = RotationReport()
    initial_b, replacement_b = registry.get("app-b/initial"), registry.get("app-b/replacement")

    check(
        client,
        report,
        registry,
        clock,
        checkpoint="warm",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )

    # Spend the interval's one forced re-read on an unregistered kid.
    probe = registry.generate("probe/unknown", owner="probe", kid="probe")
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="interval-spent",
        application=app_b,
        label="app-b",
        key=probe,
        controller=controller_b,
        accepted=False,
        consumed=None,
        source="uri-fetch",
        outcome="rejected",
    )
    assert refetch_marker_held(APP_B_URI)
    controller_b.publish(registry.document(initial_b.local_id, replacement_b.local_id))

    # The replacement is published but the interval is open: the cached set is
    # still valid material, so this is refused for now but closes by itself.
    clock.advance(10)
    waiting = check(
        client,
        report,
        registry,
        clock,
        checkpoint="interval-open",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=False,
        consumed=None,
        source="uri-cache",
        outcome="rejected",
    )
    assert waiting.outcome != "needs-attention"
    assert refetch_marker_held(APP_B_URI)

    # The old key is still served from the cache inside the window.
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="interval-open",
        application=app_b,
        label="app-b",
        key=initial_b,
        controller=controller_b,
        accepted=True,
        consumed=initial_b.local_id,
        source="uri-cache",
        outcome="accepted-uri-cache",
    )

    # Once the interval elapses, the next unknown kid re-reads and is accepted.
    clock.advance(REFETCH_INTERVAL_SECONDS)
    check(
        client,
        report,
        registry,
        clock,
        checkpoint="interval-elapsed",
        application=app_b,
        label="app-b",
        key=replacement_b,
        controller=controller_b,
        accepted=True,
        consumed=replacement_b.local_id,
        source="uri-fetch",
        outcome="accepted-uri-fetch",
    )

    with capsys.disabled():
        print()
        print(report.table())
