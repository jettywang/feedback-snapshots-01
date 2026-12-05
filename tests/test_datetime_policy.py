"""Tests for the optional integer-second ``datetime_policy`` of ``encode``.

The approval side submits timezone-aware datetimes with fractional seconds.
With ``DATETIME_POLICY_INTEGER_SECONDS`` the three time claims share one
integer-second convention:

* ``nbf`` is rounded *up*, so the token cannot be accepted before the
  approved start;
* ``iat`` and ``exp`` are rounded *down*, so the token is never marked as
  issued early and never stays valid past the approved expiry.

Tests pin a fixed clock, use equivalent time-zone inputs and exercise
sub-second windows straddling second boundaries. Each signing case pairs the
original approval payload, the real signed payload and the decode results on
both sides of the validity boundaries.
"""

from collections.abc import Iterator
from contextlib import AbstractContextManager
from datetime import datetime, timedelta, timezone, tzinfo
from typing import cast
from unittest import mock

import pytest

import jwt
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidClaimError,
)

SECRET = "s" * 32
POLICY = jwt.DATETIME_POLICY_INTEGER_SECONDS

# Fixed anchor: an exact second in UTC. Every window below is expressed as an
# offset from it, so expectations stay independent of the wall clock.
T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
EPOCH = int(T0.timestamp())

TOKYO = timezone(timedelta(hours=9))
NEW_YORK = timezone(timedelta(hours=-5))


def _freeze_now(instant: datetime) -> AbstractContextManager[object]:
    """Return a context manager freezing ``datetime.now`` at ``instant``.

    The module-level ``datetime`` binding in ``jwt.api_jwt`` is replaced by a
    subclass; isinstance checks there use the separate ``datetime_cls`` alias
    of the real stdlib class, so datetime claim values are still recognized.
    """

    class _ClockDateTime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            if tz is None:
                return instant.replace(tzinfo=None)
            return instant.astimezone(tz)

    return mock.patch("jwt.api_jwt.datetime", _ClockDateTime)


@pytest.fixture
def frozen_now() -> Iterator[datetime]:
    """Freeze ``datetime.now`` used by claim validation at ``T0``."""
    with _freeze_now(T0):
        yield T0


@pytest.fixture
def jwt_instance() -> Iterator[PyJWT]:
    yield PyJWT()


def _unsigned_payload(token: str) -> dict[str, object]:
    """Read the real signed payload without running claim validation."""
    return jwt.decode(token, options={"verify_signature": False})


def _at(seconds: float, tzinfo: timezone = timezone.utc) -> datetime:
    return T0 + timedelta(seconds=seconds)


class TestIntegerSecondsPolicy:
    def test_rounds_each_claim_with_one_convention(
        self, jwt_instance: PyJWT, frozen_now: datetime
    ) -> None:
        # Approved window (100.2, 102.9); issued at 100.1.
        approval: dict[str, object] = {
            "sub": "approval-1",
            "iat": _at(100.1),
            "nbf": _at(100.2),
            "exp": _at(102.9),
        }
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )

        signed = _unsigned_payload(token)
        # nbf rounds up to 101; iat/exp round down to 100 and 102.
        assert signed["iat"] == EPOCH + 100
        assert signed["nbf"] == EPOCH + 101
        assert signed["exp"] == EPOCH + 102

        # The rounded window [101, 102) stays inside the approved window.
        approved_nbf = cast(datetime, approval["nbf"])
        approved_exp = cast(datetime, approval["exp"])
        assert signed["nbf"] >= approved_nbf.timestamp()
        assert signed["exp"] <= approved_exp.timestamp()
        assert signed["iat"] <= signed["nbf"] < signed["exp"]

        # Original approval payload is retained untouched for internal review.
        assert approval == {
            "sub": "approval-1",
            "iat": _at(100.1),
            "nbf": _at(100.2),
            "exp": _at(102.9),
        }

    def test_window_remains_inside_approval_across_a_boundary(
        self, jwt_instance: PyJWT
    ) -> None:
        approval: dict[str, object] = {"nbf": _at(0.2), "exp": _at(2.8)}
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        signed = _unsigned_payload(token)

        assert signed["nbf"] == EPOCH + 1
        assert signed["exp"] == EPOCH + 2
        # Containment holds against the raw fractional instants.
        assert signed["nbf"] >= cast(datetime, approval["nbf"]).timestamp()
        assert signed["exp"] <= cast(datetime, approval["exp"]).timestamp()

    @pytest.mark.parametrize(
        "tzinfo",
        [timezone.utc, TOKYO, NEW_YORK],
        ids=["utc", "tokyo_plus9", "newyork_minus5"],
    )
    def test_equivalent_timezone_inputs_round_to_the_same_second(
        self, jwt_instance: PyJWT, tzinfo: timezone
    ) -> None:
        instant = _at(1.25).astimezone(tzinfo)
        approval = {
            "iat": _at(1.25).astimezone(tzinfo),
            "nbf": instant,
            "exp": _at(3.75).astimezone(tzinfo),
        }
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        signed = _unsigned_payload(token)

        assert signed == {
            "iat": EPOCH + 1,
            "nbf": EPOCH + 2,
            "exp": EPOCH + 3,
        }

    def test_naive_datetime_is_treated_as_utc(self, jwt_instance: PyJWT) -> None:
        aware = {"exp": _at(2.4)}
        naive = {"exp": _at(2.4).replace(tzinfo=None)}

        aware_token = jwt_instance.encode(
            aware, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        naive_token = jwt_instance.encode(
            naive, SECRET, algorithm="HS256", datetime_policy=POLICY
        )

        assert _unsigned_payload(aware_token) == _unsigned_payload(naive_token)
        assert _unsigned_payload(naive_token)["exp"] == EPOCH + 2

    def test_exact_whole_second_instants_are_stable(self, jwt_instance: PyJWT) -> None:
        approval = {
            "iat": _at(10.0),
            "nbf": _at(10.0),
            "exp": _at(12.0),
        }
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        signed = _unsigned_payload(token)
        assert signed == {"iat": EPOCH + 10, "nbf": EPOCH + 10, "exp": EPOCH + 12}

    def test_collapsed_window_is_rejected_before_signing(
        self, jwt_instance: PyJWT
    ) -> None:
        # Raw window is 1.6 s and still legal, but nbf rounds up to the same
        # integer second that exp rounds down to: the integer window is empty.
        approval = {"nbf": _at(0.9), "exp": _at(1.1)}
        assert approval["nbf"] < approval["exp"]  # legal before rounding

        with pytest.raises(InvalidClaimError) as exc:
            jwt_instance.encode(
                approval, SECRET, algorithm="HS256", datetime_policy=POLICY
            )

        message = str(exc.value)
        assert "nbf" in message and "exp" in message
        assert str(EPOCH + 1) in message
        # Nothing is signed and the approval object stays intact.
        assert approval == {"nbf": _at(0.9), "exp": _at(1.1)}

    def test_sub_second_window_is_rejected(self, jwt_instance: PyJWT) -> None:
        approval = {"nbf": _at(0.2), "exp": _at(0.8)}
        with pytest.raises(InvalidClaimError, match="empty or contradictory"):
            jwt_instance.encode(
                approval, SECRET, algorithm="HS256", datetime_policy=POLICY
            )

    def test_iat_after_exp_is_rejected_after_rounding(
        self, jwt_instance: PyJWT
    ) -> None:
        # Raw ordering is legal (iat < exp); floor(iat) and floor(exp) land
        # on the same second, so the rounded claims contradict each other.
        approval = {"iat": _at(3.9), "exp": _at(3.1)}
        with pytest.raises(InvalidClaimError, match="iat.*exp"):
            jwt_instance.encode(
                approval, SECRET, algorithm="HS256", datetime_policy=POLICY
            )

    def test_integer_iat_after_nbf_is_rejected(self, jwt_instance: PyJWT) -> None:
        # Integer claims bypass rounding but still share the ordering rules.
        approval = {"iat": EPOCH + 11, "nbf": EPOCH + 10, "exp": EPOCH + 20}
        with pytest.raises(InvalidClaimError, match="iat.*nbf"):
            jwt_instance.encode(
                approval, SECRET, algorithm="HS256", datetime_policy=POLICY
            )

    def test_integer_claims_are_untouched_but_still_validated(
        self, jwt_instance: PyJWT
    ) -> None:
        approval = {
            "iat": EPOCH + 10,
            "nbf": EPOCH + 10,
            "exp": EPOCH + 20,
        }
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        assert _unsigned_payload(token) == approval

        contradictory = {"nbf": EPOCH + 20, "exp": EPOCH + 10}
        with pytest.raises(InvalidClaimError):
            jwt_instance.encode(
                contradictory,
                SECRET,
                algorithm="HS256",
                datetime_policy=POLICY,
            )

    def test_unsupported_policy_value_raises_value_error(
        self, jwt_instance: PyJWT
    ) -> None:
        with pytest.raises(ValueError, match="Unsupported datetime_policy"):
            jwt_instance.encode(
                {"sub": "x"}, SECRET, algorithm="HS256", datetime_policy="nearest"
            )


class TestBoundaryDecodes:
    """Pair the signed token with decode results on both window edges."""

    def test_valid_window_decodes_inside_and_fails_outside(
        self, jwt_instance: PyJWT, frozen_now: datetime
    ) -> None:
        # Rounded window: nbf = T+101, exp = T+102.
        approval = {
            "sub": "boundary-case",
            "iat": _at(100.1),
            "nbf": _at(100.2),
            "exp": _at(102.9),
        }
        token = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=POLICY
        )
        signed = _unsigned_payload(token)
        assert signed == {
            "sub": "boundary-case",
            "iat": EPOCH + 100,
            "nbf": EPOCH + 101,
            "exp": EPOCH + 102,
        }

        # Frozen clock is T0, before iat (T+100) and nbf (T+101): the token
        # is immature; iat is validated before nbf.
        with pytest.raises(ImmatureSignatureError, match="iat"):
            jwt_instance.decode(token, SECRET, algorithms=["HS256"])

        # Past iat but still before nbf: the not-before guard rejects it.
        between_iat_and_nbf = T0 + timedelta(seconds=100.5)
        with _freeze_now(between_iat_and_nbf):
            with pytest.raises(ImmatureSignatureError, match="nbf"):
                jwt_instance.decode(token, SECRET, algorithms=["HS256"])

        # Inside the integer window: a real signature-verified decode works.
        inside = T0 + timedelta(seconds=101.5)
        with _freeze_now(inside):
            decoded = jwt_instance.decode(token, SECRET, algorithms=["HS256"])
        assert decoded["sub"] == "boundary-case"

        # Exactly at nbf: valid (nbf check is nbf <= now).
        at_nbf = T0 + timedelta(seconds=101)
        with _freeze_now(at_nbf):
            jwt_instance.decode(token, SECRET, algorithms=["HS256"])

        # Exactly at exp: expired (exp check is now < exp).
        at_exp = T0 + timedelta(seconds=102)
        with _freeze_now(at_exp):
            with pytest.raises(ExpiredSignatureError):
                jwt_instance.decode(token, SECRET, algorithms=["HS256"])

    def test_rejected_window_has_no_signed_token(self, jwt_instance: PyJWT) -> None:
        approval = {"nbf": _at(0.9), "exp": _at(1.1)}
        with pytest.raises(InvalidClaimError):
            jwt_instance.encode(
                approval, SECRET, algorithm="HS256", datetime_policy=POLICY
            )
        # The raw approval values remain the audit record; no token exists.
        assert approval == {"nbf": _at(0.9), "exp": _at(1.1)}


class TestLegacyBehaviorUnchanged:
    def test_default_policy_truncates_fractional_seconds(
        self, jwt_instance: PyJWT
    ) -> None:
        approval: dict[str, object] = {
            "iat": _at(100.9),
            "nbf": _at(100.9),
            "exp": _at(102.1),
        }
        token_default = jwt_instance.encode(approval, SECRET, algorithm="HS256")
        token_explicit_none = jwt_instance.encode(
            approval, SECRET, algorithm="HS256", datetime_policy=None
        )

        expected = {
            "iat": EPOCH + 100,
            "nbf": EPOCH + 100,
            "exp": EPOCH + 102,
        }
        assert _unsigned_payload(token_default) == expected
        assert _unsigned_payload(token_explicit_none) == expected
        # nbf truncation moves the effective start earlier than the approval:
        # precisely what the new policy exists to prevent.
        assert expected["nbf"] < cast(datetime, approval["nbf"]).timestamp()

    def test_default_policy_does_not_validate_ordering(
        self, jwt_instance: PyJWT
    ) -> None:
        # Contradictory integer claims still sign without the opt-in policy.
        approval = {"nbf": EPOCH + 20, "exp": EPOCH + 10}
        token = jwt_instance.encode(approval, SECRET, algorithm="HS256")
        assert _unsigned_payload(token) == approval

    def test_caller_payload_is_never_mutated(self, jwt_instance: PyJWT) -> None:
        approval = {"iat": _at(1.1), "nbf": _at(1.2), "exp": _at(3.8)}
        snapshot = {key: value for key, value in approval.items()}

        jwt_instance.encode(approval, SECRET, algorithm="HS256", datetime_policy=POLICY)
        jwt_instance.encode(approval, SECRET, algorithm="HS256")

        assert approval == snapshot
        assert all(isinstance(value, datetime) for value in approval.values())
