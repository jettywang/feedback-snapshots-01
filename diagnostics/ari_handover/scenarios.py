"""Scripted handover incident replayed against Certbot's real decision code.

Every check below calls ``certbot._internal.renewal.should_autorenew`` and the
real ``acme.client.ClientV2.renewal_time``. Only the clock, the CA transport,
and the filesystem fixture are controlled.
"""
from __future__ import annotations

import dataclasses
import datetime
import os
import re
from typing import Optional

from acme import client as acme_client
from certbot._internal import renewal

from .clock import FixedClock
from .fake_ca import FakeCA, Suggestion
from .lineage import CertSpec, LineageHarness, Observable

UTC = datetime.timezone.utc

# --- Fixed incident chronology ------------------------------------------------

T0 = datetime.datetime(2026, 11, 30, 11, 55, 0, tzinfo=UTC)   # first console warning
T1 = datetime.datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)    # second console warning
T2 = datetime.datetime(2026, 11, 30, 12, 0, 1, tzinfo=UTC)    # live cert unreadable
T3 = datetime.datetime(2026, 11, 30, 12, 0, 2, tzinfo=UTC)    # rollback pointer to v1
T4 = datetime.datetime(2026, 11, 30, 12, 0, 3, tzinfo=UTC)    # handover completes to v2
T5 = datetime.datetime(2026, 11, 30, 12, 0, 4, tzinfo=UTC)    # v3 archived, not deployed
T5B = datetime.datetime(2026, 11, 30, 12, 0, 35, tzinfo=UTC)   # cache elapsed; newest archive read
T6 = datetime.datetime(2026, 11, 30, 12, 5, 0, tzinfo=UTC)    # CA stops publishing ARI
T7 = datetime.datetime(2026, 11, 30, 12, 10, 0, tzinfo=UTC)   # Retry-After still in future
T7B = datetime.datetime(2026, 11, 30, 12, 12, 0, tzinfo=UTC)  # 90-day default-lifetime cert
T8 = datetime.datetime(2026, 11, 30, 12, 15, 0, tzinfo=UTC)   # archive trimmed to old cert
T9 = datetime.datetime(2026, 11, 30, 12, 15, 1, tzinfo=UTC)   # live repointed to old cert
T9B = datetime.datetime(2026, 12, 15, 0, 59, 0, tzinfo=UTC)
T10 = datetime.datetime(2026, 12, 15, 1, 0, 1, tzinfo=UTC)    # old cert's suggestion is due

# Both CA suggestions deliberately fall on 2026-12-15.
OLD_WINDOW = (
    datetime.datetime(2026, 12, 15, 0, 0, 0, tzinfo=UTC),
    datetime.datetime(2026, 12, 15, 2, 0, 0, tzinfo=UTC),
)
HANDOVER_WINDOW = (
    datetime.datetime(2026, 12, 15, 0, 30, 0, tzinfo=UTC),
    datetime.datetime(2026, 12, 15, 1, 30, 0, tzinfo=UTC),
)
PENDING_WINDOW = (
    datetime.datetime(2026, 12, 15, 1, 0, 0, tzinfo=UTC),
    datetime.datetime(2026, 12, 15, 2, 30, 0, tzinfo=UTC),
)

V1 = CertSpec(
    label="v1-old-live",
    version=1,
    serial=1001,
    akid=b"OLD!",
    not_before=datetime.datetime(2026, 10, 1, 0, 0, 0, tzinfo=UTC),
    not_after=datetime.datetime(2027, 1, 9, 0, 0, 0, tzinfo=UTC),
)
V2 = CertSpec(
    label="v2-handover",
    version=2,
    serial=2002,
    akid=b"NEW!",
    not_before=datetime.datetime(2026, 11, 1, 0, 0, 0, tzinfo=UTC),
    not_after=datetime.datetime(2027, 2, 9, 0, 0, 0, tzinfo=UTC),
)
V3 = CertSpec(
    label="v3-pending",
    version=3,
    serial=3003,
    akid=b"LTE!",
    not_before=datetime.datetime(2026, 11, 10, 0, 0, 0, tzinfo=UTC),
    not_after=datetime.datetime(2027, 2, 18, 0, 0, 0, tzinfo=UTC),
)


@dataclasses.dataclass
class ARICall:
    """One observed ``ClientV2.renewal_time`` invocation."""

    cert_id: str
    cert_key: str
    cert_pem: bytes
    requested_url: Optional[str]
    suggested_time: Optional[datetime.datetime]
    retry_after: Optional[datetime.datetime]
    display_id: str = ""
    error: str = ""


@dataclasses.dataclass
class Decision:
    """One real ``should_autorenew`` call and the evidence around it."""

    at: datetime.datetime
    label: str
    live_cert_id: str
    decision_cert_id: str
    ari_call: Optional[ARICall]
    cache_before: dict
    cache_after: dict
    cache_owner_claimed: bool
    consulted_cert_id: str
    due: bool
    basis: str
    basis_cert_id: str
    ari_date: Optional[str]
    local_default_date: Optional[str]
    effective_date: Optional[str]
    error: str = ""


@dataclasses.dataclass
class Checkpoint:
    at: datetime.datetime
    label: str
    observable: Observable


class RecordingClient:
    """Thin proxy that records the real ARI call and still performs it."""

    def __init__(self, client: acme_client.ClientV2, ca: FakeCA,
                 identities: dict[str, str]) -> None:
        self.client = client
        self.ca = ca
        self.identities = identities
        self.call: Optional[ARICall] = None

    def renewal_time(self, cert_pem: bytes):
        requests_before = len(self.ca.requests)
        cert_id, cert_key = cert_identity(cert_pem)
        display_id = self.identities.get(cert_key, cert_id)
        try:
            suggested, retry_after = self.client.renewal_time(cert_pem)
        except Exception as exc:
            self.call = ARICall(
                cert_id=cert_id, cert_key=cert_key, cert_pem=cert_pem,
                requested_url=_last_request(self.ca.requests, requests_before),
                suggested_time=None, retry_after=None, display_id=display_id,
                error=f"{type(exc).__name__}: {exc}")
            raise
        self.call = ARICall(
            cert_id=cert_id, cert_key=cert_key, cert_pem=cert_pem,
            requested_url=_last_request(self.ca.requests, requests_before),
            suggested_time=suggested, retry_after=retry_after,
            display_id=display_id)
        return suggested, retry_after


class DecisionPool:
    """Mimics ``renewal.AriClientPool`` with recording clients."""

    def __init__(self, ca: FakeCA, identities: dict[str, str]) -> None:
        self.ca = ca
        self.client = RecordingClient(acme_client.ClientV2(ca.directory, ca),
                                      ca, identities)

    def get(self, _server: str) -> RecordingClient:
        return self.client

    @property
    def call(self) -> Optional[ARICall]:
        return self.client.call


@dataclasses.dataclass
class ScenarioResult:
    checkpoints: list[Checkpoint]
    decisions: list[Decision]
    suggestions: list[Suggestion]
    events: list
    unconfirmed: list[str]


def run_scenario() -> ScenarioResult:
    """Replay the incident. Deterministic: fixed clock, fixed keys, fixed CA."""
    clock = FixedClock(T0)
    identities: dict[str, str] = {}
    checkpoints: list[Checkpoint] = []
    decisions: list[Decision] = []
    ca = FakeCA(retry_after_seconds=30)
    suggestions = [
        Suggestion(V1.cert_key(), OLD_WINDOW[0], OLD_WINDOW[1], "handover.example.test",
                   "issued for the certificate that was live before handover"),
        Suggestion(V2.cert_key(), HANDOVER_WINDOW[0], HANDOVER_WINDOW[1],
                   "handover.example.test", "issued for the handover certificate"),
        Suggestion(V3.cert_key(), PENDING_WINDOW[0], PENDING_WINDOW[1],
                   "handover.example.test", "issued for an archived, undeployed cert"),
    ]
    for suggestion in suggestions:
        ca.suggest(suggestion)

    with LineageHarness() as harness, clock.patch():
        harness.install_versions([V1])
        identities.update(_identities_for([V1]))
        harness.point_live(1, T0, action="initial-live-pointer")
        harness.set_renew_before_expiry("1 day")

        checkpoints.append(Checkpoint(
            T0, "baseline: archive=v1, live=v1", harness.read_observable(T0)))
        decisions.append(decide(harness, ca, clock, T0, "first-console-warning", identities))

        # Certbot has written the successor into archive but has not moved /live.
        harness.append_version(V2, prior_version=1, at=T1)
        identities.update(_identities_for([V2]))
        clock.advance_to(T1)
        checkpoints.append(Checkpoint(
            T1, "archive=v1,v2; live still v1 (handover in progress)",
            harness.read_observable(T1)))
        decisions.append(decide(harness, ca, clock, T1, "second-console-warning", identities))

        # The live symlink disappears briefly during the handover.
        clock.advance_to(T2)
        harness.hide_live_cert(T2)
        checkpoints.append(Checkpoint(
            T2, "live/cert.pem absent (temporary read failure)",
            harness.read_observable(T2)))
        decisions.append(decide(harness, ca, clock, T2, "live-unreadable", identities))

        # The pointer is restored to the old cert while v2 remains archived.
        clock.advance_to(T3)
        harness.restore_live_cert(1, T3)
        checkpoints.append(Checkpoint(
            T3, "live restored to v1; v2 remains in archive",
            harness.read_observable(T3)))
        decisions.append(decide(harness, ca, clock, T3, "live-back-to-old", identities))

        # Handover completes through Certbot's own link updater.
        clock.advance_to(T4)
        harness.switch_live(2, T4)
        checkpoints.append(Checkpoint(
            T4, "live switched to v2 via update_all_links_to",
            harness.read_observable(T4)))
        decisions.append(decide(harness, ca, clock, T4, "live-switched-to-new", identities))

        # A newer cert is archived but pending deployment.
        harness.append_version(V3, prior_version=2, at=T5)
        identities.update(_identities_for([V3]))
        clock.advance_to(T5)
        checkpoints.append(Checkpoint(
            T5, "archive adds v3; live remains v2",
            harness.read_observable(T5)))
        decisions.append(decide(harness, ca, clock, T5, "newest-archive-pending", identities))

        # Once the 30-second Retry-After elapses, the next check reads ARI for
        # the newest archive cert (v3) even though /live still serves v2.
        clock.advance_to(T5B)
        decisions.append(decide(harness, ca, clock, T5B, "newest-archive-refetch", identities))
        checkpoints.append(Checkpoint(
            T5B, "after refetch: cache now owned by v3",
            harness.read_observable(T5B)))

        # The fake CA drops the renewalInfo field; Certbot must fall back to
        # its own lifetime-based calculation for the newest archive cert.
        clock.advance_to(T6)
        ca.ari_enabled = False
        harness.set_renew_before_expiry(None)
        harness.set_ari_retry_after("")
        checkpoints.append(Checkpoint(
            T6, "CA no longer advertises renewalInfo; archive=v1,v2,v3; live=v2",
            harness.read_observable(T6)))
        decisions.append(decide(harness, ca, clock, T6, "local-computation", identities))

        # Retry-After is again in the future, so Certbot skips the CA call and
        # falls back locally even though renewalInfo exists.
        clock.advance_to(T7)
        ca.ari_enabled = True
        harness.set_ari_retry_after("2026-11-30T13:00:00",
                                    owner=f"v2@{V2.fingerprint()[:16]}")
        checkpoints.append(Checkpoint(
            T7, "ari_retry_after=13:00 still in future; CA would answer but is skipped",
            harness.read_observable(T7)))
        decisions.append(decide(harness, ca, clock, T7, "cache-skip-local-fallback", identities))

        # Finally, use Certbot's own default lifetime rule instead of the
        # hand-built 100-day certs, so the locally computed date differs from
        # the two ARI dates that share 2026-12-15.
        clock.advance_to(T7B)
        harness.set_ari_retry_after("")
        ca.ari_enabled = False
        harness.set_renew_before_expiry(None)
        harness.point_live(1, T7B, action="prep-default-lifetime")
        new_version = harness.next_version()
        harness.install_default_lifetime_cert(prior_version=1, at=T7B)
        identities.update(_identities_for([harness.spec(new_version)]))
        harness.switch_live(new_version, T7B)
        checkpoints.append(Checkpoint(
            T7B, f"90-day default-lifetime cert v{new_version}; ARI intentionally absent",
            harness.read_observable(T7B)))
        decisions.append(decide(harness, ca, clock, T7B, "default-local-rule", identities))

        # The archive is trimmed to the old cert while /live still points at
        # the removed v2. The deployed identity is unconfirmable, and the
        # stale cache still names the cert that produced it.
        clock.advance_to(T8)
        removed_id = f"v2@{V2.fingerprint()[:16]}"
        harness.remove_version(new_version)
        harness.remove_version(2)
        harness.remove_version(3)
        harness.set_ari_retry_after("2026-11-30T12:00:00", owner=removed_id)
        checkpoints.append(Checkpoint(
            T8, "archive=v1 only; /live still points at removed v2; "
                "stale cache from removed v2 remains",
            harness.read_observable(T8)))
        decisions.append(decide(harness, ca, clock, T8, "old-cert-only-unconfirmed", identities))

        # The cache is cleared and all four live links are restored to v1
        # through Certbot's own updater. At 00:59 the old cert is not yet due;
        # at 01:00:01 it is due on v1's own ARI suggestion (same calendar date
        # as v2's, different source).
        ca.ari_enabled = True
        clock.advance_to(T9B)
        harness.set_ari_retry_after("")
        harness.point_live(1, T9B, action="restore-all-live-links-to-old")
        checkpoints.append(Checkpoint(
            T9B, "live restored to v1 one minute before its ARI midpoint",
            harness.read_observable(T9B)))
        decisions.append(decide(harness, ca, clock, T9B, "old-cert-not-yet-due", identities))

        clock.advance_to(T10)
        checkpoints.append(Checkpoint(
            T10, "clock crosses v1's ARI midpoint; live=v1",
            harness.read_observable(T10)))
        decisions.append(decide(harness, ca, clock, T10, "old-cert-due", identities))

        unconfirmed = collect_unconfirmed(checkpoints, decisions)

    return ScenarioResult(checkpoints, decisions, suggestions, harness.events, unconfirmed)


def decide(harness: LineageHarness, ca: FakeCA, clock: FixedClock,
           at: datetime.datetime, label: str,
           identities: dict[str, str]) -> Decision:
    """Run one real renewal decision and capture exact ARI evidence."""
    obs = harness.read_observable(at)
    try:
        lineage = harness.reload()
    except Exception as exc:
        return Decision(
            at=at, label=label, live_cert_id=obs.live_cert_id,
            decision_cert_id=obs.decision_cert_id, ari_call=None,
            cache_before={}, cache_after={}, cache_owner_claimed=False,
            consulted_cert_id=obs.decision_cert_id, due=False,
            basis="unconfirmed: RenewableCert cannot load", basis_cert_id="unconfirmed",
            ari_date=None, effective_date=None,
            local_default_date=fmt_date(local_default_for_archive(harness)),
            error=sanitize_paths(f"{type(exc).__name__}: {exc}"))

    cache_before = read_cache(lineage)
    pool = DecisionPool(ca, identities)
    error = ""
    try:
        due = renewal.should_autorenew(lineage, pool)
    except Exception as exc:
        due = False
        error = sanitize_paths(f"{type(exc).__name__}: {exc}")
    call = pool.call
    if call is not None and call.suggested_time is not None:
        _record_cache_owner(harness, lineage, call.display_id)
    cache_after = read_cache(harness.reload())

    basis_cert_id = call.display_id if call else obs.decision_cert_id
    local_date = (local_default_for_pem(call.cert_pem) if call
                  else local_default_for_archive(harness))

    if call is None:
        if cache_before.get("ari_retry_after"):
            basis = "no ARI call: cache retry-after in future"
        else:
            basis = "no ARI call"
    elif call.error:
        basis = "ARI error; continued without ARI"
    elif call.suggested_time is not None:
        basis = "ARI suggested window"
    else:
        basis = "no renewalInfo; local lifetime calculation"

    # Describe the date Certbot would act on, independent of whether "now"
    # has crossed it. The report needs both the ARI date and the local
    # fallback date even when the decision is "not due yet".
    effective = None
    if call is None:
        if "renew_before_expiry" in lineage.configuration:
            effective = renew_before_expiry_time(lineage, clock)
            basis = "cache skip -> renew_before_expiry" if cache_before.get(
                "ari_retry_after") else "renew_before_expiry"
        else:
            effective = local_default_for_archive(harness)
            basis = ("cache skip -> local lifetime calculation"
                     if cache_before.get("ari_retry_after")
                     else "local lifetime calculation")
    elif call.suggested_time is not None:
        effective = call.suggested_time
    elif "renew_before_expiry" in lineage.configuration:
        effective = renew_before_expiry_time(lineage, clock)
        basis = "renew_before_expiry"
    else:
        effective = local_default_for_pem(call.cert_pem)
        if due and effective is not None and clock.now(UTC) > effective:
            basis = "local lifetime calculation (past its date)"

    ari_date = fmt_date(call.suggested_time) if call is not None else None
    return Decision(
        at=at, label=label, live_cert_id=obs.live_cert_id,
        decision_cert_id=obs.decision_cert_id, ari_call=call,
        cache_before=cache_before, cache_after=cache_after,
        cache_owner_claimed=bool(call and call.suggested_time is not None),
        consulted_cert_id=obs.decision_cert_id, due=due,
        basis=basis, basis_cert_id=basis_cert_id,
        ari_date=ari_date,
        effective_date=fmt_date(effective), local_default_date=fmt_date(local_date),
        error=error)


def collect_unconfirmed(checkpoints: list[Checkpoint],
                        decisions: list[Decision]) -> list[str]:
    """Statements the timeline cannot prove; kept separate from decisions."""
    items: list[str] = []
    seen = set()

    def add(key: str, text: str) -> None:
        if key not in seen:
            seen.add(key)
            items.append(text)

    for checkpoint in checkpoints:
        obs = checkpoint.observable
        if obs.live_fingerprint is None:
            add(f"live-{checkpoint.at}",
                f"{fmt_time(checkpoint.at)} — deployed certificate identity is "
                f"unconfirmed ({sanitize_paths(obs.live_read_error) or 'live/cert.pem unreadable'}). "
                f"Newest archive cert for comparison: {obs.decision_cert_id}.")
        if obs.latest_common_fingerprint is None:
            add(f"lcv-{checkpoint.at}",
                f"{fmt_time(checkpoint.at)} — newest archive version is unconfirmed: "
                f"{sanitize_paths('; '.join(obs.unreadable)) or 'no readable archive files'}.")

    for decision in decisions:
        if decision.error:
            add(f"err-{decision.at}",
                f"{fmt_time(decision.at)} — decision could not be evaluated: "
                f"{decision.error}.")
        if decision.ari_call and decision.ari_call.error:
            add(f"ari-{decision.at}",
                f"{fmt_time(decision.at)} — ARI request for "
                f"{decision.ari_call.cert_id} failed: {decision.ari_call.error}. "
                "No suggested date is claimed for this row.")
        if decision.ari_call is None and decision.cache_before.get("ari_retry_after"):
            add(f"cache-{decision.at}",
                f"{fmt_time(decision.at)} — no CA request was made because "
                f"ari_retry_after={decision.cache_before['ari_retry_after']} is in "
                "the future. Certbot stores only Retry-After, not the cached "
                "suggestedWindow, so no ARI date can be recovered for this row; the "
                "effective date is a local calculation.")
        consulted = decision.consulted_cert_id
        if (decision.live_cert_id != "unreadable" and
                decision.live_cert_id != consulted):
            add(f"mismatch-{decision.at}",
                f"{fmt_time(decision.at)} — the decision reads the newest "
                f"archive cert {consulted}, while /live serves "
                f"{decision.live_cert_id}. Any suggested date belongs to the "
                "consulted cert, not the deployed one.")
    return items


def _record_cache_owner(harness: LineageHarness, lineage, cert_id: str) -> None:
    """Attach the consulted certificate id to the cache for report attribution.

    Production Certbot persists only ``ari_retry_after``; it does not retain
    the suggestedWindow or the certificate identity. This sidecar is
    diagnostic-only, is ignored by ``should_autorenew``, and lets the report
    answer "which cert does this cache belong to?" without guessing.
    """
    from certbot._internal import storage
    storage.atomic_rewrite(
        lineage.configfile.filename,
        {"acme_renewal_info": {"ari_cert_id": cert_id}},
    )


def _last_request(requests: list[str], before: int) -> Optional[str]:
    return requests[-1] if len(requests) > before else None


def _fingerprint_for_version(harness: LineageHarness, version: int) -> str:
    return harness.spec(version).fingerprint()[:16]


def _identities_for(specs: list[CertSpec]) -> dict[str, str]:
    return {
        spec.cert_key(): f"v{spec.version}@{spec.fingerprint()[:16]}"
        for spec in specs
    }


def read_cache(lineage) -> dict:
    if "acme_renewal_info" not in lineage.configfile:
        return {}
    return {str(k): str(v) for k, v in lineage.configfile["acme_renewal_info"].items()}


def local_default_for_archive(harness: LineageHarness) -> Optional[datetime.datetime]:
    try:
        version = harness.reload().latest_common_version()
        path = os.path.join(harness.archive_dir, f"cert{version}.pem")
        with open(path, "rb") as f:
            return renewal._default_renewal_time(f.read())
    except Exception:
        return None


def local_default_for_pem(pem: bytes) -> Optional[datetime.datetime]:
    try:
        return renewal._default_renewal_time(pem)
    except Exception:
        return None


def renew_before_expiry_time(lineage, clock: FixedClock) -> Optional[datetime.datetime]:
    interval = lineage.configuration.get("renew_before_expiry")
    if not interval:
        return None
    from certbot._internal import storage
    return storage.add_time_interval(clock.now(UTC), interval)


def cert_identity(pem: bytes) -> tuple[str, str]:
    from acme.client import _renewal_info_path_component
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert = x509.load_pem_x509_certificate(pem)
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()[:16]
    return fingerprint, _renewal_info_path_component(cert)


def fmt_date(value: Optional[datetime.datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(UTC).date().isoformat()


def fmt_time(value: Optional[datetime.datetime]) -> str:
    if value is None:
        return "—"
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


_PATH_RE = re.compile(r"/[^\s:]*certbot-ari-diag-[^/\s]+/config")
_ROOT_RE = re.compile(r"/[^\s:]*/certbot-ari-diag-[^/\s]+")


def sanitize_paths(text: str) -> str:
    """Remove per-run temp paths so generated artifacts are reproducible."""
    text = _PATH_RE.sub("<config>", text)
    return _ROOT_RE.sub("<tmp>", text)
