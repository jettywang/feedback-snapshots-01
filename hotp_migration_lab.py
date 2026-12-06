"""
Local acceptance harness for the HOTP enrollment migration regression
(feedback task FB-20261207-WORK-58544).

The lab models the customer-service migration boundary around the real PyOTP
library. It keeps three counters with distinct sources apart:

1. ``enrollment_initial`` -- the initial HMAC counter PyOTP derives from the
   registration material. For an ``otpauth://hotp/...`` URI the query
   parameter ``counter`` is parsed into ``HOTP.initial_count``; when the
   parameter is absent PyOTP uses its constructor default of ``0``. Its only
   source is the historical registration material.
2. ``business_cursor`` -- the per-device progress saved by the business
   store. It is the ``counter=`` argument handed to ``HOTP.verify`` /
   ``HOTP.at`` and it advances only through a successful verification commit.
   Its only source is the verification flow.
3. the HMAC input actually consumed by the password match -- ``HOTP.at``
   computes ``generate_otp(initial_count + counter)``, so the spy records
   both the business ``counter=`` kwarg and the absolute ``generate_otp``
   input.

``MigrationImporter`` is the correct migration: a registration import seeds a
new device from the PyOTP-derived initial count, but a repeated import never
replaces an already persisted business cursor. ``WrongRollbackImporter`` is
the deliberately broken control: it rebuilds the row from registration
material and rolls the business cursor back to the enrollment start on every
import. The regression tests run the identical scenario against both and
require the behavioral checks (actual counter, persisted checkpoint, next
verification) to fail on the control.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

import pyotp  # noqa: E402

# RFC 4226 test secret ("12345678901234567890") in base32, 160 decoded bits.
SECRET_A = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
# A second, distinct 20-byte secret so device ownership cannot be confused.
SECRET_B = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

DEVICE_A = "hardware-token-a"
DEVICE_B = "hardware-token-b"

# Device A's historical registration explicitly carries counter=100.
REGISTRATION_INITIAL_A = 100
# Device A already consumed relative steps 0..4 in the old business store;
# the next verification must pass counter=5 to HOTP.
BUSINESS_CURSOR_A = 5


def registration_uri_a() -> str:
    """Device A's historical registration material with an explicit counter."""
    return pyotp.HOTP(
        SECRET_A,
        name=DEVICE_A,
        issuer="Helpdesk",
        initial_count=REGISTRATION_INITIAL_A,
    ).provisioning_uri()


def registration_uri_b() -> str:
    """Device B's legacy registration material with NO explicit counter."""
    return f"otpauth://hotp/Helpdesk:{DEVICE_B}?secret={SECRET_B}&issuer=Helpdesk"


def code_for(registration_uri: str, relative_counter: int) -> str:
    """Produce the code the hardware token would show at a relative counter."""
    hotp = pyotp.parse_uri(registration_uri)
    assert isinstance(hotp, pyotp.HOTP)
    return hotp.at(relative_counter)


@dataclass(frozen=True)
class LegacyRegistration:
    """Historical enrollment material from the old customer-service store."""

    device_id: str
    uri: str
    explicit_counter: int | None  # The recorded URI counter; None means absent.


@dataclass
class LegacyDeviceRecord:
    """One old device row: registration material plus the old business cursor."""

    device_id: str
    registration: LegacyRegistration
    saved_cursor: int | None  # Business-saved next counter; None = never verified.


@dataclass
class NewDeviceRow:
    """A row in the new storage."""

    device_id: str
    registration_uri: str
    enrollment_initial: int  # PyOTP-derived from the registration material.
    cursor: int  # Business-saved next counter passed to HOTP.verify(counter=).
    verified: bool
    applied_cursors: list[int] = field(default_factory=list)


class NewStorage:
    """In-memory new storage with an optional gate on verification commits."""

    def __init__(self) -> None:
        self.rows: dict[str, NewDeviceRow] = {}
        self.events: list[str] = []
        self._held_commit: tuple[str, int] | None = None
        self.commit_gate_paused: set[str] = set()

    def get(self, device_id: str) -> NewDeviceRow | None:
        return self.rows.get(device_id)

    def cursor(self, device_id: str) -> int:
        return self.rows[device_id].cursor

    def snapshot(self) -> dict[str, int]:
        return {device_id: row.cursor for device_id, row in self.rows.items()}

    def upsert_import_row(self, row: NewDeviceRow) -> None:
        self.rows[row.device_id] = row
        self.events.append(f"import-upsert:{row.device_id}:cursor={row.cursor}")

    def pause_commit(self, device_id: str) -> None:
        """Pause the persistence write of a verification commit for one device."""
        self.commit_gate_paused.add(device_id)

    def resume_commit(self, device_id: str) -> None:
        """Release the gate and flush a commit that was held while paused."""
        self.commit_gate_paused.discard(device_id)
        held = self._held_commit
        if held is not None and held[0] == device_id:
            self._apply_cursor(held[0], held[1], event="commit-flush")
            self._held_commit = None

    def commit_cursor(self, device_id: str, next_cursor: int) -> bool:
        """Persist an advanced cursor after a successful verification.

        Returns True when the write was applied immediately and False when it
        was held by the pause gate (the verification itself already succeeded).
        """
        if device_id in self.commit_gate_paused:
            self._held_commit = (device_id, next_cursor)
            self.events.append(f"commit-held:{device_id}:next={next_cursor}")
            return False
        self._apply_cursor(device_id, next_cursor, event="commit")
        return True

    def _apply_cursor(self, device_id: str, next_cursor: int, *, event: str) -> None:
        row = self.rows[device_id]
        row.cursor = next_cursor
        row.verified = True
        row.applied_cursors.append(next_cursor)
        self.events.append(f"{event}:{device_id}:cursor={next_cursor}")


class MigrationImporter:
    """Correct migration importer with provenance-preserving upsert semantics."""

    importer_name = "correct-preserving-importer"

    def __init__(self, store: NewStorage) -> None:
        self.store = store
        self.imported_initial: dict[str, int] = {}

    def derive_initial(self, registration: LegacyRegistration) -> int:
        """Let PyOTP derive the enrollment initial count from the material."""
        parsed = pyotp.parse_uri(registration.uri)
        assert isinstance(parsed, pyotp.HOTP)
        return parsed.initial_count

    def load_legacy_record(self, record: LegacyDeviceRecord) -> NewDeviceRow:
        """Initial cutover load: registration material AND business cursor."""
        initial = self.derive_initial(record.registration)
        self.imported_initial[record.device_id] = initial
        existing = self.store.get(record.device_id)
        if existing is not None:
            existing.registration_uri = record.registration.uri
            existing.enrollment_initial = initial
            if record.saved_cursor is not None:
                existing.cursor = record.saved_cursor
                existing.verified = True
            self.store.events.append(
                f"cutover-preserve:{record.device_id}:cursor={existing.cursor}"
            )
            return existing
        cursor = record.saved_cursor if record.saved_cursor is not None else 0
        row = NewDeviceRow(
            device_id=record.device_id,
            registration_uri=record.registration.uri,
            enrollment_initial=initial,
            cursor=cursor,
            verified=record.saved_cursor is not None,
        )
        self.store.upsert_import_row(row)
        return row

    def import_registration(self, registration: LegacyRegistration) -> NewDeviceRow:
        """Import (or re-import) historical registration material only.

        A new device is seeded at the PyOTP-derived initial step. An existing
        verified device keeps its business cursor: registration material is
        provenance, not progress.
        """
        initial = self.derive_initial(registration)
        self.imported_initial[registration.device_id] = initial
        existing = self.store.get(registration.device_id)
        if existing is not None:
            existing.registration_uri = registration.uri
            existing.enrollment_initial = initial
            self.store.events.append(
                f"import-preserve:{registration.device_id}:cursor={existing.cursor}"
            )
            return existing
        row = NewDeviceRow(
            device_id=registration.device_id,
            registration_uri=registration.uri,
            enrollment_initial=initial,
            cursor=0,
            verified=False,
        )
        self.store.upsert_import_row(row)
        return row


class WrongRollbackImporter(MigrationImporter):
    """Deliberate wrong-rollback control.

    Every registration import rebuilds the device row from the enrollment
    material and resets the business cursor to relative step 0, which is the
    HMAC position of the URI initial counter (``initial_count + 0``). This is
    the regression the acceptance checks must catch; the class exists so the
    test suite can prove its teeth.
    """

    importer_name = "wrong-rollback-control"

    def import_registration(self, registration: LegacyRegistration) -> NewDeviceRow:
        initial = self.derive_initial(registration)
        self.imported_initial[registration.device_id] = initial
        existing = self.store.get(registration.device_id)
        if existing is not None:
            existing.registration_uri = registration.uri
            existing.enrollment_initial = initial
            existing.cursor = 0
            existing.verified = False
            self.store.events.append(
                f"import-ROLLBACK:{registration.device_id}:cursor=0"
            )
            return existing
        row = NewDeviceRow(
            device_id=registration.device_id,
            registration_uri=registration.uri,
            enrollment_initial=initial,
            cursor=0,
            verified=False,
        )
        self.store.upsert_import_row(row)
        return row


class RecordingHOTP(pyotp.HOTP):
    """HOTP subclass that records the absolute counters fed to the HMAC."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.hmac_inputs: list[int] = []

    def generate_otp(self, input: int) -> str:  # type: ignore[override]
        self.hmac_inputs.append(input)
        return super().generate_otp(input)


@dataclass
class VerifyObservation:
    device_id: str
    presented_code: str
    passed_counter: int  # The counter= kwarg actually handed to HOTP.verify.
    initial_count: int  # HOTP.initial_count derived from registration material.
    hmac_inputs: list[int]  # Absolute generate_otp inputs (initial_count + counter).
    matched: bool


class VerificationService:
    """The business verification path: cursor comes from storage, never URI."""

    def __init__(self, store: NewStorage) -> None:
        self.store = store
        self.observations: list[VerifyObservation] = []

    def verify(self, device_id: str, code: str) -> VerifyObservation:
        row = self.store.get(device_id)
        if row is None:
            raise KeyError(f"unknown device: {device_id}")

        instances: list[RecordingHOTP] = []

        def recording_factory(secret: str, **kwargs: Any) -> RecordingHOTP:
            hotp = RecordingHOTP(secret, **kwargs)
            instances.append(hotp)
            return hotp

        hotp = pyotp.parse_uri(row.registration_uri, hotp_factory=recording_factory)  # type: ignore[arg-type]
        assert isinstance(hotp, RecordingHOTP)

        # The business cursor is the only source of the counter argument.
        matched = hotp.verify(code, counter=row.cursor)
        observation = VerifyObservation(
            device_id=device_id,
            presented_code=code,
            passed_counter=row.cursor,
            initial_count=hotp.initial_count,
            hmac_inputs=list(hotp.hmac_inputs),
            matched=bool(matched),
        )
        self.observations.append(observation)

        if matched:
            # The commit advances the persisted cursor by exactly one step.
            self.store.commit_cursor(device_id, row.cursor + 1)
        return observation


@dataclass
class InterleavedReport:
    importer_name: str
    observations: list[VerifyObservation]
    snapshots: dict[str, dict[str, int]]
    import_initial: dict[str, int]
    events: list[str]


def _legacy_records() -> tuple[LegacyDeviceRecord, LegacyDeviceRecord]:
    registration_a = LegacyRegistration(
        DEVICE_A, registration_uri_a(), REGISTRATION_INITIAL_A
    )
    registration_b = LegacyRegistration(DEVICE_B, registration_uri_b(), None)
    record_a = LegacyDeviceRecord(
        DEVICE_A, registration_a, saved_cursor=BUSINESS_CURSOR_A
    )
    record_b = LegacyDeviceRecord(DEVICE_B, registration_b, saved_cursor=None)
    return record_a, record_b


def run_interleaved_acceptance(
    importer_factory: Callable[[NewStorage], MigrationImporter],
) -> InterleavedReport:
    """Script the exact choreography from the task.

    A has just verified at its business cursor; its commit write is paused.
    While the write is paused the historical registration batch is imported
    (duplicate import). Then the delayed commit flushes, and the next
    verification plus device B (never verified, no explicit counter) run.
    """
    record_a, record_b = _legacy_records()
    feed_a = record_a.registration
    feed_b = record_b.registration

    store = NewStorage()
    importer = importer_factory(store)

    # Initial cutover: old store snapshot carries registration + business cursor.
    importer.load_legacy_record(record_a)
    importer.load_legacy_record(record_b)

    snapshots: dict[str, dict[str, int]] = {"initial-load": store.snapshot()}

    service = VerificationService(store)

    # The token shows the code at the business-saved cursor 5 (HMAC input 105).
    code_a_at_cursor_5 = code_for(feed_a.uri, BUSINESS_CURSOR_A)
    store.pause_commit(DEVICE_A)
    first_a = service.verify(DEVICE_A, code_a_at_cursor_5)
    assert first_a.matched, "fixture code for A at cursor 5 must verify"
    snapshots["verify-commit-held"] = store.snapshot()

    # While A's verification persistence is delayed, the migration job imports
    # the historical registration materials of the two migrated batches.
    # Batch 1 is A's registration (explicit counter); it is replayed twice to
    # prove a repeated import is idempotent and never rewrites progress.
    # Batch 2 is B's registration (no explicit counter).
    importer.import_registration(feed_a)
    importer.import_registration(feed_a)
    importer.import_registration(feed_b)
    snapshots["reimport-while-write-paused"] = store.snapshot()

    # Let the delayed verification commit complete.
    store.resume_commit(DEVICE_A)
    snapshots["commit-flushed"] = store.snapshot()

    # Next verification: the token's next code is at relative counter 6 (106).
    code_a_at_cursor_6 = code_for(feed_a.uri, BUSINESS_CURSOR_A + 1)
    next_a = service.verify(DEVICE_A, code_a_at_cursor_6)
    assert next_a.matched, "fixture code for A at cursor 6 must verify"
    snapshots["next-verify-committed"] = store.snapshot()

    # The just-consumed code at counter 6 must be rejected at cursor 7.
    service.verify(DEVICE_A, code_a_at_cursor_6)

    # Device B's first verification: no explicit registration counter -> 0.
    code_b_at_0 = code_for(feed_b.uri, 0)
    first_b = service.verify(DEVICE_B, code_b_at_0)
    assert first_b.matched, "fixture code for B at default cursor 0 must verify"
    snapshots["b-first-verify-committed"] = store.snapshot()

    # A's next code must not authenticate on device B.
    service.verify(DEVICE_B, code_a_at_cursor_6)

    return InterleavedReport(
        importer_name=importer.importer_name,
        observations=service.observations,
        snapshots=snapshots,
        import_initial=dict(importer.imported_initial),
        events=list(store.events),
    )


def evaluate_interleaved(report: InterleavedReport) -> list[str]:
    """Return the list of violated acceptance invariants (empty == green)."""
    failures: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    need(
        report.import_initial.get(DEVICE_A) == REGISTRATION_INITIAL_A,
        "A: PyOTP must derive initial_count=100 from the explicit URI counter, "
        f"got {report.import_initial.get(DEVICE_A)!r}",
    )
    need(
        report.import_initial.get(DEVICE_B) == 0,
        "B: absent URI counter must fall back to PyOTP initial_count=0, "
        f"got {report.import_initial.get(DEVICE_B)!r}",
    )

    by_counter: dict[tuple[str, int], VerifyObservation] = {
        (observation.device_id, observation.passed_counter): observation
        for observation in report.observations
    }

    first_a = by_counter.get((DEVICE_A, BUSINESS_CURSOR_A))
    need(first_a is not None and first_a.matched, "A: first verification at business cursor 5 must succeed")
    need(
        first_a is not None and first_a.initial_count == REGISTRATION_INITIAL_A,
        "A: the verifier must be built from registration material (initial_count=100)",
    )
    need(
        first_a is not None and first_a.hmac_inputs == [REGISTRATION_INITIAL_A + BUSINESS_CURSOR_A],
        f"A: actual HMAC counter for the first check must be 105, got {first_a.hmac_inputs if first_a else None}",
    )

    snaps = report.snapshots
    need(snaps["initial-load"].get(DEVICE_A) == BUSINESS_CURSOR_A, "A: initial cutover must carry business cursor 5")
    need(snaps["initial-load"].get(DEVICE_B) == 0, "B: never-verified device starts at cursor 0")
    need(
        snaps["verify-commit-held"].get(DEVICE_A) == BUSINESS_CURSOR_A,
        "A: the paused commit must not change the committed cursor before flush",
    )
    need(
        snaps["reimport-while-write-paused"].get(DEVICE_A) == BUSINESS_CURSOR_A,
        "A: re-import during the delayed commit must preserve business cursor 5; "
        "a rollback importer resets it to 0 (wrong-rollback control)",
    )
    need(
        snaps["reimport-while-write-paused"].get(DEVICE_B) == 0,
        "B: re-import must keep the fresh device at cursor 0",
    )
    need(
        snaps["commit-flushed"].get(DEVICE_A) == BUSINESS_CURSOR_A + 1,
        "A: completing the delayed commit must persist cursor 6",
    )

    next_a = by_counter.get((DEVICE_A, BUSINESS_CURSOR_A + 1))
    need(next_a is not None and next_a.matched, "A: next verification at persisted cursor 6 must succeed")
    need(
        next_a is not None and next_a.hmac_inputs == [REGISTRATION_INITIAL_A + BUSINESS_CURSOR_A + 1],
        f"A: next check must use HMAC counter 106, got {next_a.hmac_inputs if next_a else None}",
    )
    need(
        snaps["next-verify-committed"].get(DEVICE_A) == BUSINESS_CURSOR_A + 2,
        "A: the next verification commit must advance the persisted cursor to 7",
    )

    replay_a = by_counter.get((DEVICE_A, BUSINESS_CURSOR_A + 2))
    need(
        replay_a is not None and not replay_a.matched,
        "A: the consumed code at counter 6 must be rejected when replayed at cursor 7",
    )

    first_b = by_counter.get((DEVICE_B, 0))
    need(first_b is not None and first_b.matched, "B: first verification at default cursor 0 must succeed")
    need(
        first_b is not None and first_b.initial_count == 0 and first_b.hmac_inputs == [0],
        f"B: first check must use PyOTP default initial_count=0/HMAC 0, "
        f"got initial={first_b.initial_count if first_b else None} "
        f"inputs={first_b.hmac_inputs if first_b else None}",
    )
    need(snaps["b-first-verify-committed"].get(DEVICE_B) == 1, "B: first verification commit must advance cursor to 1")

    cross = [
        observation
        for observation in report.observations
        if observation.device_id == DEVICE_B
        and observation.presented_code == code_for(registration_uri_a(), BUSINESS_CURSOR_A + 1)
    ]
    need(bool(cross) and not cross[-1].matched, "ownership: A's code must not verify against device B")

    return failures


@dataclass
class PostCommitReport:
    importer_name: str
    first_observation: VerifyObservation
    next_observation: VerifyObservation
    cursor_after_commit: int
    cursor_after_reimport: int
    import_initial: dict[str, int]
    events: list[str]


def run_post_commit_reimport(
    importer_factory: Callable[[NewStorage], MigrationImporter],
) -> PostCommitReport:
    """Classic duplicate-import ordering: verify + save first, import after.

    This is the ordering in which a resetting importer directly causes the
    next verification to target the enrollment initial counter.
    """
    record_a, _ = _legacy_records()
    registration_a = record_a.registration

    store = NewStorage()
    importer = importer_factory(store)
    importer.load_legacy_record(record_a)

    service = VerificationService(store)
    first = service.verify(DEVICE_A, code_for(registration_a.uri, BUSINESS_CURSOR_A))
    assert first.matched
    cursor_after_commit = store.cursor(DEVICE_A)

    # Duplicate import of the historical registration after the progress save.
    importer.import_registration(registration_a)
    cursor_after_reimport = store.cursor(DEVICE_A)

    # The genuine next device code (relative counter 6 / HMAC 106).
    next_observation = service.verify(
        DEVICE_A, code_for(registration_a.uri, BUSINESS_CURSOR_A + 1)
    )

    return PostCommitReport(
        importer_name=importer.importer_name,
        first_observation=first,
        next_observation=next_observation,
        cursor_after_commit=cursor_after_commit,
        cursor_after_reimport=cursor_after_reimport,
        import_initial=dict(importer.imported_initial),
        events=list(store.events),
    )


def evaluate_post_commit(report: PostCommitReport) -> list[str]:
    """Behavioral invariants for the verify-save-then-reimport ordering."""
    failures: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    first = report.first_observation
    need(first.matched, "first A verification must succeed")
    need(
        first.passed_counter == BUSINESS_CURSOR_A and first.hmac_inputs == [REGISTRATION_INITIAL_A + BUSINESS_CURSOR_A],
        f"first check must pass business cursor 5 / HMAC 105 to HOTP, "
        f"got counter={first.passed_counter} inputs={first.hmac_inputs}",
    )
    need(report.cursor_after_commit == BUSINESS_CURSOR_A + 1, "the verification save must persist cursor 6")
    need(
        report.cursor_after_reimport == BUSINESS_CURSOR_A + 1,
        "re-import after the saved verification must keep cursor 6 instead of "
        "rolling back to the enrollment start (wrong-rollback control)",
    )

    next_ = report.next_observation
    need(next_.matched, "the genuine next code at cursor 6 must verify after a duplicate import")
    need(
        next_.passed_counter == BUSINESS_CURSOR_A + 1
        and next_.hmac_inputs == [REGISTRATION_INITIAL_A + BUSINESS_CURSOR_A + 1],
        f"next verification must pass cursor 6 / HMAC 106 to HOTP, "
        f"got counter={next_.passed_counter} inputs={next_.hmac_inputs}",
    )
    return failures


def weak_initial_value_check(report: PostCommitReport) -> bool:
    """The shallow check the task warns about: compare only import initials.

    Parsing the registration material is correct for both the preserving and
    the rollback importer, so this check stays green on the mutant and cannot
    by itself prove progress was preserved.
    """
    return report.import_initial.get(DEVICE_A) == REGISTRATION_INITIAL_A
