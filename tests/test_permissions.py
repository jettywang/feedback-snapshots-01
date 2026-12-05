"""Tests for endpoint permission projection.

The tokens below are fixed, locally signed fixtures loaded from
``tests/keys/permission_tokens.json``.  They are signed once with one local
HMAC key and are never regenerated, so the tests also cover tokens issued
before the projection existed.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

import jwt
from jwt import DecodeError, PermissionPolicy, PermissionProjection

from .utils import key_path

with open(key_path("permission_tokens.json")) as f:
    FIXTURES = json.load(f)

FIXED_KEY: str = FIXTURES["key"]
ALGORITHM: str = FIXTURES["algorithm"]
TOKENS: dict[str, str] = FIXTURES["tokens"]

READ_AND_SUBMIT = TOKENS["read_and_submit_legacy_scope"]
BOTH_REPRESENTATIONS = TOKENS["both_representations"]
EXPLICITLY_EMPTY = TOKENS["explicitly_empty"]
MISSING = TOKENS["missing"]
LEGACY_READ_ONLY = TOKENS["legacy_read_only"]
LEGACY_SUBMIT_ONLY = TOKENS["legacy_submit_only"]

IDENTITY = ("iss", "sub", "role")

READ_ENDPOINT = PermissionPolicy(
    allowed_operations={"ticket:read"},
    claims=("scp", "scope"),
)
SUBMIT_ENDPOINT = PermissionPolicy(
    allowed_operations={"ticket:submit"},
    claims=("scp", "scope"),
)


def decode_with(policy: PermissionPolicy, token: str) -> PermissionProjection:
    decoded = jwt.decode_complete(
        token,
        FIXED_KEY,
        algorithms=[ALGORITHM],
        permissions=policy,
    )
    projection = decoded["permissions"]
    assert isinstance(projection, PermissionProjection)
    return projection


@pytest.mark.parametrize(
    ("token", "expected_operations", "expected_source", "expected_representation"),
    [
        (READ_AND_SUBMIT, {"ticket:read"}, "scope", "string"),
        (BOTH_REPRESENTATIONS, {"ticket:read"}, "scp", "array"),
        (EXPLICITLY_EMPTY, set(), "scp", "array"),
        (MISSING, set(), None, None),
        (LEGACY_READ_ONLY, {"ticket:read"}, "scope", "string"),
    ],
)
def test_read_endpoint_capabilities(
    token: str,
    expected_operations: set[str],
    expected_source: str | None,
    expected_representation: str | None,
) -> None:
    projection = decode_with(READ_ENDPOINT, token)
    assert set(projection.operations) == expected_operations
    assert projection.source == expected_source
    assert projection.representation == expected_representation


@pytest.mark.parametrize(
    ("token", "expected_operations", "expected_source", "expected_representation"),
    [
        (READ_AND_SUBMIT, {"ticket:submit"}, "scope", "string"),
        (BOTH_REPRESENTATIONS, {"ticket:submit"}, "scp", "array"),
        (EXPLICITLY_EMPTY, set(), "scp", "array"),
        (MISSING, set(), None, None),
        (LEGACY_READ_ONLY, set(), "scope", "string"),
    ],
)
def test_submit_endpoint_capabilities(
    token: str,
    expected_operations: set[str],
    expected_source: str | None,
    expected_representation: str | None,
) -> None:
    projection = decode_with(SUBMIT_ENDPOINT, token)
    assert set(projection.operations) == expected_operations
    assert projection.source == expected_source
    assert projection.representation == expected_representation


def test_same_token_yields_two_independent_views() -> None:
    read = decode_with(READ_ENDPOINT, READ_AND_SUBMIT)
    submit = decode_with(SUBMIT_ENDPOINT, READ_AND_SUBMIT)

    # The token grants both operations, but each endpoint still sees only
    # its own.  The two views are not merged into one wider capability set.
    assert set(read.operations) == {"ticket:read"}
    assert set(submit.operations) == {"ticket:submit"}
    assert "ticket:submit" not in read
    assert "ticket:read" not in submit


def test_explicitly_empty_and_missing_are_both_empty_but_distinguishable() -> None:
    empty = decode_with(READ_ENDPOINT, EXPLICITLY_EMPTY)
    missing = decode_with(READ_ENDPOINT, MISSING)

    assert empty.operations == missing.operations == frozenset()
    assert empty.source == "scp"
    assert empty.representation == "array"
    assert missing.source is None
    assert missing.representation is None


def test_legacy_scope_string_still_decodes_for_both_endpoints() -> None:
    read = decode_with(READ_ENDPOINT, LEGACY_READ_ONLY)
    submit = decode_with(SUBMIT_ENDPOINT, LEGACY_READ_ONLY)

    assert read.operations == frozenset({"ticket:read"})
    assert read.source == "scope"
    assert read.representation == "string"
    assert submit.operations == frozenset()
    assert submit.source == "scope"

    submit_only = decode_with(SUBMIT_ENDPOINT, LEGACY_SUBMIT_ONLY)
    assert submit_only.operations == frozenset({"ticket:submit"})
    assert submit_only.source == "scope"


def test_claim_precedence_is_explicit_and_never_unions_claims() -> None:
    all_operations = {"ticket:read", "ticket:submit", "ticket:assign"}
    scope_only = PermissionPolicy(allowed_operations=all_operations, claims=("scope",))
    scp_only = PermissionPolicy(allowed_operations=all_operations, claims=("scp",))
    default = PermissionPolicy(allowed_operations=all_operations)

    scope_projection = decode_with(scope_only, BOTH_REPRESENTATIONS)
    scp_projection = decode_with(scp_only, BOTH_REPRESENTATIONS)
    default_projection = decode_with(default, BOTH_REPRESENTATIONS)

    assert scope_projection.operations == frozenset({"ticket:assign"})
    assert scope_projection.source == "scope"
    assert scp_projection.operations == frozenset({"ticket:read", "ticket:submit"})
    assert scp_projection.source == "scp"
    assert default_projection.operations == scp_projection.operations
    assert default_projection.source == "scp"


def test_operations_are_capped_by_endpoint_allow_list() -> None:
    policy = PermissionPolicy(
        allowed_operations={"ticket:read", "ticket:delete"},
        claims=("scope",),
    )
    projection = decode_with(policy, READ_AND_SUBMIT)

    assert projection.operations == frozenset({"ticket:read"})
    assert "ticket:delete" not in projection
    assert "ticket:submit" not in projection


def test_no_allowed_operations_grants_nothing() -> None:
    policy = PermissionPolicy(claims=("scope",))
    projection = decode_with(policy, READ_AND_SUBMIT)
    assert projection.operations == frozenset()


def test_projection_does_not_change_verified_identity_payload() -> None:
    decoded = jwt.decode_complete(
        READ_AND_SUBMIT,
        FIXED_KEY,
        algorithms=[ALGORITHM],
        permissions=READ_ENDPOINT,
    )

    payload = decoded["payload"]
    projection = decoded["permissions"]

    assert projection.payload is payload
    assert payload["iss"] == "urn:ticket-idp"
    assert payload["sub"] == "agent-42"
    assert payload["role"] == "dispatcher"
    assert payload["scope"] == "ticket:read ticket:submit"
    for claim in IDENTITY:
        assert claim in payload
    assert decoded["header"] == {"alg": ALGORITHM, "typ": "JWT"}


def test_plain_decode_and_decode_complete_keep_original_behavior() -> None:
    plain = jwt.decode(READ_AND_SUBMIT, FIXED_KEY, algorithms=[ALGORITHM])
    complete = jwt.decode_complete(READ_AND_SUBMIT, FIXED_KEY, algorithms=[ALGORITHM])

    assert plain == complete["payload"]
    assert "permissions" not in complete
    assert plain["iss"] == "urn:ticket-idp"
    assert plain["sub"] == "agent-42"
    assert plain["role"] == "dispatcher"
    assert plain["scope"] == "ticket:read ticket:submit"


def test_old_projection_does_not_update_when_payload_changes() -> None:
    payload: dict[str, Any] = {"sub": "agent-7", "scp": ["ticket:read"]}
    policy = PermissionPolicy(allowed_operations={"ticket:read", "ticket:submit"})
    projection = policy.project(payload)

    payload["scp"] = ["ticket:read", "ticket:submit"]
    assert projection.operations == frozenset({"ticket:read"})
    assert projection.source == "scp"


def test_projection_summary_uses_stable_order() -> None:
    projection = decode_with(READ_ENDPOINT, READ_AND_SUBMIT)
    summary = projection.as_dict()

    assert summary["operations"] == ["ticket:read"]
    assert summary["source"] == "scope"
    assert summary["representation"] == "string"
    assert summary["payload"] == projection.payload


def test_explicitly_null_claim_selects_source_and_grants_nothing() -> None:
    policy = PermissionPolicy(allowed_operations={"ticket:read"})
    payload = {"sub": "agent-7", "scp": None, "scope": "ticket:read"}
    projection = policy.project(payload)

    assert projection.operations == frozenset()
    assert projection.source == "scp"
    assert projection.representation == "null"


def test_malformed_permission_claims_raise_decode_error() -> None:
    payload: dict[str, Any] = {"sub": "agent-7", "scp": ["ticket:read", 42]}
    token = jwt.encode(payload, FIXED_KEY, algorithm=ALGORITHM)

    with pytest.raises(DecodeError, match="array entries must be strings"):
        jwt.decode_complete(
            token,
            FIXED_KEY,
            algorithms=[ALGORITHM],
            permissions=PermissionPolicy(allowed_operations={"ticket:read"}),
        )

    payload = {"sub": "agent-7", "scope": {"ticket:read": True}}
    token = jwt.encode(payload, FIXED_KEY, algorithm=ALGORITHM)
    with pytest.raises(DecodeError, match="expected a string or an array"):
        jwt.decode_complete(
            token,
            FIXED_KEY,
            algorithms=[ALGORITHM],
            permissions=PermissionPolicy(allowed_operations={"ticket:read"}),
        )


def test_policy_construction_validates_arguments() -> None:
    with pytest.raises(TypeError, match="not a single string"):
        PermissionPolicy(allowed_operations="ticket:read")

    with pytest.raises(TypeError, match="not a single string"):
        PermissionPolicy(claims="scope")

    with pytest.raises(ValueError, match="at least one"):
        PermissionPolicy(claims=())

    with pytest.raises(ValueError, match="duplicates"):
        PermissionPolicy(claims=("scope", "scope"))

    with pytest.raises(ValueError, match="must not be empty"):
        PermissionPolicy(allowed_operations={"ticket:read", ""})

    assert PermissionPolicy().claims == ("scp", "scope")
