"""Tests for the post-verification claim field projection.

The projection is the trust-boundary control that turns a verified JWT
payload into explicitly approved public events and restricted internal
views.  These tests cover path expression, whole-block vs leaf approval,
list and empty-shape handling, deep-copy isolation, read-only views,
policy wiring and a real signed-token end-to-end scenario.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import jwt
from jwt.projection import (
    IDENTITY_CLAIM_PATHS,
    ClaimProjector,
    ProjectionError,
    ProjectionPolicy,
    ReadOnlyDict,
    ReadOnlyList,
    freeze_projection,
    normalize_path,
    project_claims,
    project_verified,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ACCEPTANCE_SCRIPT = REPO_ROOT / "scripts" / "acceptance_field_projection.py"


SAMPLE_CLAIMS: dict[str, Any] = {
    "iss": "accounts.example",
    "sub": "acct-0001",
    "aud": ["bus", "audit"],
    "iat": 1_700_000_000,
    "exp": 1_700_003_600,
    "jti": "jti-0001",
    "status": "active",
    "roles": ["member", "admin"],
    "profile": {
        "display_name": "Alice",
        "email": "alice@example.test",
        "avatar_url": None,
        "tags": ["news", "beta"],
        "aliases": [],
        "note": "internal profile note",
        "address": {"city": "Shanghai", "street": "secret-street"},
    },
    "bank": {"account": "secret-bank-account"},
    "password_hash": "secret-password-hash",
    "internal": {"clearance": "L4", "note": "secret-internal-note"},
    "items": [
        {"id": 1, "label": "first", "secret": "item-secret-1"},
        {"id": 2, "label": "second"},
    ],
}


class TestNormalizePath:
    @pytest.mark.parametrize(
        ("spec", "expected"),
        [
            ("sub", ("sub",)),
            ("profile.email", ("profile", "email")),
            ("profile.tags[0]", ("profile", "tags", 0)),
            ("items[0].id", ("items", 0, "id")),
            ("matrix[1][2]", ("matrix", 1, 2)),
            (("profile", "email"), ("profile", "email")),
            (["profile", "tags", 0], ("profile", "tags", 0)),
            (("items", 0, "id"), ("items", 0, "id")),
        ],
    )
    def test_normalizes_supported_forms(
        self, spec: Any, expected: tuple[Any, ...]
    ) -> None:
        assert normalize_path(spec) == expected

    @pytest.mark.parametrize(
        "spec",
        [
            "",
            ".profile",
            "profile.",
            "profile..email",
            "profile.[0]",
            "profile[",
            "profile[0",
            123,
            None,
            ["profile", 3.14],
            ["", "email"],
            b"profile.email",
        ],
    )
    def test_rejects_invalid_paths(self, spec: Any) -> None:
        with pytest.raises(ProjectionError):
            normalize_path(spec)


class TestProjectClaims:
    def test_leaf_paths_project_only_named_leaves(self) -> None:
        result = project_claims(
            SAMPLE_CLAIMS, ["jti", "sub", "profile.display_name", "profile.email"]
        )
        assert result == {
            "jti": "jti-0001",
            "sub": "acct-0001",
            "profile": {
                "display_name": "Alice",
                "email": "alice@example.test",
            },
        }

    def test_container_path_approves_whole_block(self) -> None:
        result = project_claims(SAMPLE_CLAIMS, ["profile"])
        assert result == {"profile": SAMPLE_CLAIMS["profile"]}
        assert result["profile"] is not SAMPLE_CLAIMS["profile"]

    def test_block_and_leaf_paths_merge_without_expanding_leaf_scope(self) -> None:
        # Explicit block grant brings the whole profile; an additional leaf
        # grant is redundant but must not error or change the result shape.
        result = project_claims(SAMPLE_CLAIMS, ["profile.display_name", "profile"])
        assert result["profile"] == SAMPLE_CLAIMS["profile"]

        # Leaf grants alone never pull in siblings or the parent block.
        leaf_only = project_claims(
            SAMPLE_CLAIMS, ["profile.display_name", "profile.address.city"]
        )
        assert leaf_only == {
            "profile": {"display_name": "Alice", "address": {"city": "Shanghai"}}
        }
        assert "email" not in leaf_only["profile"]
        assert "street" not in leaf_only["profile"]["address"]

    def test_list_field_is_copied_as_a_whole_value(self) -> None:
        result = project_claims(SAMPLE_CLAIMS, ["roles", "profile.tags"])
        assert result == {
            "roles": ["member", "admin"],
            "profile": {"tags": ["news", "beta"]},
        }
        assert result["roles"] is not SAMPLE_CLAIMS["roles"]
        assert result["profile"]["tags"] is not SAMPLE_CLAIMS["profile"]["tags"]

    def test_list_element_paths_grant_individual_elements(self) -> None:
        result = project_claims(
            SAMPLE_CLAIMS, ["items[0].id", "items[1]", "items[0].label"]
        )
        assert result == {
            "items": [
                {"id": 1, "label": "first"},
                {"id": 2, "label": "second"},
            ]
        }
        assert "secret" not in result["items"][0]
        assert result["items"][1] == {"id": 2, "label": "second"}

    def test_null_and_empty_containers_keep_actual_shape(self) -> None:
        result = project_claims(
            SAMPLE_CLAIMS,
            ["profile.avatar_url", "profile.aliases", "profile.tags"],
        )
        assert result["profile"]["avatar_url"] is None
        assert result["profile"]["aliases"] == []
        assert isinstance(result["profile"]["aliases"], list)
        assert result["profile"]["tags"] == ["news", "beta"]

    def test_missing_paths_are_skipped_by_default(self) -> None:
        assert project_claims(SAMPLE_CLAIMS, ["profile.missing", "nope"]) == {}
        result = project_claims(SAMPLE_CLAIMS, ["sub", "profile.missing.leaf"])
        assert result == {"sub": "acct-0001"}

    def test_missing_paths_can_be_materialized_as_null(self) -> None:
        result = project_claims(SAMPLE_CLAIMS, ["profile.missing"], on_missing="null")
        assert result == {"profile": {"missing": None}}

    def test_invalid_on_missing_and_input_type(self) -> None:
        with pytest.raises(ProjectionError):
            project_claims(SAMPLE_CLAIMS, ["sub"], on_missing="bogus")
        with pytest.raises(ProjectionError):
            project_claims([("a", 1)], ["a"])  # type: ignore[arg-type]

    def test_incompatible_overlapping_paths_fail_loudly(self) -> None:
        # A scalar route and a deeper route through the same key cannot both
        # be materialized; the null-missing path exposes the contradiction.
        claims = {"a": 1}
        with pytest.raises(ProjectionError):
            project_claims(claims, ["a", "a.b"], on_missing="null")

    def test_projection_is_deep_isolated_from_source(self) -> None:
        result = project_claims(SAMPLE_CLAIMS, ["profile", "items"])
        result["profile"]["display_name"] = "mutated"
        result["profile"]["address"]["city"] = "Beijing"
        result["profile"]["tags"].append("extra")
        result["items"][0]["id"] = 999
        result["items"][0].setdefault("injected", True)

        assert SAMPLE_CLAIMS["profile"]["display_name"] == "Alice"
        assert SAMPLE_CLAIMS["profile"]["address"]["city"] == "Shanghai"
        assert SAMPLE_CLAIMS["profile"]["tags"] == ["news", "beta"]
        assert SAMPLE_CLAIMS["items"][0]["id"] == 1
        assert "injected" not in SAMPLE_CLAIMS["items"][0]

    def test_two_projections_do_not_share_mutable_content(self) -> None:
        first = project_claims(SAMPLE_CLAIMS, ["profile"])
        second = project_claims(SAMPLE_CLAIMS, ["profile"])
        first["profile"]["tags"].append("from-first")
        first["profile"]["address"]["city"] = "Mutable"

        assert second["profile"]["tags"] == ["news", "beta"]
        assert second["profile"]["address"]["city"] == "Shanghai"
        assert first["profile"] is not second["profile"]


class TestReadOnlyViews:
    def test_freeze_wraps_mappings_and_lists(self) -> None:
        frozen = freeze_projection({"a": [1, {"b": 2}], "c": None})
        assert isinstance(frozen, ReadOnlyDict)
        assert isinstance(frozen["a"], ReadOnlyList)
        assert isinstance(frozen["a"][1], ReadOnlyDict)
        assert frozen["c"] is None
        assert json.dumps(frozen) == json.dumps({"a": [1, {"b": 2}], "c": None})

    @pytest.mark.parametrize(
        "mutation",
        [
            lambda view: view.__setitem__("x", 1),
            lambda view: view.__delitem__("x"),
            lambda view: view.update({"x": 1}),
            lambda view: view.pop("a"),
            lambda view: view.clear(),
            lambda view: view.setdefault("x", 1),
        ],
    )
    def test_readonly_mapping_rejects_mutations(self, mutation: Any) -> None:
        view = freeze_projection({"a": {"b": [1]}})
        with pytest.raises(TypeError):
            mutation(view)

    @pytest.mark.parametrize(
        "mutation",
        [
            lambda view: view.__setitem__(0, 9),
            lambda view: view.append(9),
            lambda view: view.extend([9]),
            lambda view: view.insert(0, 9),
            lambda view: view.pop(),
            lambda view: view.clear(),
            lambda view: view.sort(),
            lambda view: view.reverse(),
        ],
    )
    def test_readonly_list_rejects_mutations(self, mutation: Any) -> None:
        view = freeze_projection({"a": [1, 2]})
        with pytest.raises(TypeError):
            mutation(view["a"])

    def test_project_readonly_returns_frozen_structure(self) -> None:
        view = project_claims(
            SAMPLE_CLAIMS, ["profile.display_name", "profile.tags"], readonly=True
        )
        assert isinstance(view, ReadOnlyDict)
        assert isinstance(view["profile"], ReadOnlyDict)
        assert isinstance(view["profile"]["tags"], ReadOnlyList)
        with pytest.raises(TypeError):
            view["profile"]["display_name"] = "changed"


class TestPolicyAndProjector:
    def test_policy_validates_paths_at_construction(self) -> None:
        policy = ProjectionPolicy("public", ["sub", "profile.name"])
        assert policy.paths == (("sub",), ("profile", "name"))
        assert policy.readonly is False

        with pytest.raises(ProjectionError):
            ProjectionPolicy("bad", ["nope..path"])

    def test_policy_projects_raw_and_complete_results(self) -> None:
        policy = ProjectionPolicy("public", ["jti", "profile.display_name"])
        assert policy.project(SAMPLE_CLAIMS) == {
            "jti": "jti-0001",
            "profile": {"display_name": "Alice"},
        }

        complete = {
            "header": {"alg": "EdDSA", "kid": "k1"},
            "payload": SAMPLE_CLAIMS,
            "signature": b"signature-bytes",
        }
        assert policy.project_verified(complete) == policy.project(SAMPLE_CLAIMS)
        assert project_verified(complete, ["sub"]) == {"sub": "acct-0001"}
        # A plain payload is accepted as well.
        assert project_verified(SAMPLE_CLAIMS, ["sub"]) == {"sub": "acct-0001"}

    def test_projector_accepts_mapping_and_policies(self) -> None:
        policies: dict[str, Any] = {
            "public": ["jti", "profile.display_name"],
            "internal": ProjectionPolicy("internal", ["profile"], readonly=True),
        }
        projector = ClaimProjector(policies)
        assert projector.names == ("public", "internal")

        public = projector.project("public", SAMPLE_CLAIMS)
        internal = projector.project("internal", SAMPLE_CLAIMS)
        assert public == {"jti": "jti-0001", "profile": {"display_name": "Alice"}}
        assert isinstance(internal, ReadOnlyDict)
        assert internal["profile"]["email"] == "alice@example.test"

        all_views = projector.project_all(SAMPLE_CLAIMS)
        assert set(all_views) == {"public", "internal"}

    def test_projector_accepts_iterable_of_policies(self) -> None:
        projector = ClaimProjector(
            [
                ProjectionPolicy("a", ["sub"]),
                ProjectionPolicy("b", ["jti"], readonly=True),
            ]
        )
        assert projector.names == ("a", "b")
        assert isinstance(projector.project("b", SAMPLE_CLAIMS), ReadOnlyDict)

    def test_projector_rejects_unknown_name_and_empty_config(self) -> None:
        projector = ClaimProjector({"public": ["sub"]})
        with pytest.raises(ProjectionError):
            projector.project("missing", SAMPLE_CLAIMS)
        with pytest.raises(ProjectionError):
            ClaimProjector({})
        with pytest.raises(ProjectionError):
            ClaimProjector([object()])  # type: ignore[list-item]


class TestVerifiedTokenEndToEnd:
    """Real local signing + verification + two-view isolation scenario."""

    @pytest.fixture()
    def signed_results(self) -> dict[str, dict[str, Any]]:
        pytest.importorskip("cryptography")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        now = int(time.time())

        claims_alice = {
            "iss": "accounts.example",
            "sub": "alice",
            "aud": ["bus", "audit"],
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "jti": "jti-alice",
            "status": "active",
            "roles": ["member", "admin"],
            "profile": {
                "display_name": "Alice",
                "avatar_url": None,
                "tags": ["news"],
                "aliases": [],
                "ssn": "SECRET-ALICE-SSN",
                "address": {"street": "SECRET-ALICE-STREET"},
            },
            "password_hash": "SECRET-ALICE-HASH",
        }
        claims_bob = {
            "iss": "accounts.example",
            "sub": "bob",
            "aud": ["bus", "audit"],
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "jti": "jti-bob",
            "status": "active",
            "roles": ["member"],
            "profile": {
                "display_name": "Bob",
                "avatar_url": "https://example/bob.png",
                "tags": [],
                "aliases": ["bob-alias"],
                "ssn": "SECRET-BOB-SSN",
            },
            "password_hash": "SECRET-BOB-HASH",
        }

        results: dict[str, dict[str, Any]] = {}
        tokens = {
            name: jwt.encode(
                claims, private_key, algorithm="EdDSA", headers={"kid": "k1"}
            )
            for name, claims in (("alice", claims_alice), ("bob", claims_bob))
        }
        for name, token in tokens.items():
            results[name] = jwt.decode_complete(
                token,
                public_key,
                algorithms=["EdDSA"],
                audience="bus",
                issuer="accounts.example",
            )
        return results

    def test_two_views_from_same_verification_are_isolated(
        self, signed_results: dict[str, dict[str, Any]]
    ) -> None:
        policies: dict[str, Any] = {
            "public": [
                *IDENTITY_CLAIM_PATHS,
                "status",
                "profile.display_name",
                "profile.avatar_url",
                "profile.tags",
                "profile.aliases",
            ],
            "internal": ProjectionPolicy(
                "internal",
                [*IDENTITY_CLAIM_PATHS, "roles", "profile"],
                readonly=True,
            ),
        }
        projector = ClaimProjector(policies)

        public_alice = projector.project("public", signed_results["alice"])
        public_bob = projector.project("public", signed_results["bob"])
        internal_alice = projector.project("internal", signed_results["alice"])
        source_alice = signed_results["alice"]["payload"]

        # Exact approved shape and empty states.
        assert set(public_alice) == {
            "iss",
            "sub",
            "aud",
            "exp",
            "nbf",
            "iat",
            "jti",
            "status",
            "profile",
        }
        assert public_alice["profile"] == {
            "display_name": "Alice",
            "avatar_url": None,
            "tags": ["news"],
            "aliases": [],
        }
        assert public_bob["profile"]["tags"] == []
        assert public_bob["profile"]["avatar_url"] == "https://example/bob.png"

        # No unapproved value is visible in either public event.
        for event, secrets in (
            (
                public_alice,
                ["SECRET-ALICE-SSN", "SECRET-ALICE-STREET", "SECRET-ALICE-HASH"],
            ),
            (public_bob, ["SECRET-BOB-SSN", "SECRET-BOB-HASH"]),
        ):
            wire = json.dumps(event)
            for secret in secrets:
                assert secret not in wire

        # The restricted internal view explicitly approves the whole block.
        assert internal_alice["profile"]["ssn"] == "SECRET-ALICE-SSN"
        assert internal_alice["profile"]["address"]["street"] == "SECRET-ALICE-STREET"
        assert internal_alice["roles"] == ["member", "admin"]

        # Same authentication details across verified result and both views.
        for claim in IDENTITY_CLAIM_PATHS:
            assert public_alice[claim] == source_alice[claim]
            assert internal_alice[claim] == source_alice[claim]

        # Mutate one outgoing public object (leaf + nested list).
        public_alice["profile"]["display_name"] = "MUTATED"
        public_alice["profile"]["tags"].append("mutated")
        public_alice["profile"]["aliases"].append("mutated-alias")

        # Verified original and read-only internal view are unchanged.
        assert source_alice["profile"]["display_name"] == "Alice"
        assert source_alice["profile"]["tags"] == ["news"]
        assert source_alice["profile"]["aliases"] == []
        assert internal_alice["profile"]["display_name"] == "Alice"
        assert internal_alice["profile"]["tags"] == ["news"]
        assert internal_alice["profile"]["aliases"] == []

        # The other public output keeps its own shape and empty state.
        assert public_bob["profile"]["display_name"] == "Bob"
        assert public_bob["profile"]["tags"] == []
        assert public_bob["profile"]["aliases"] == ["bob-alias"]


class TestAcceptanceScript:
    def test_acceptance_drill_script_passes(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ACCEPTANCE_SCRIPT)],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=120,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "ACCEPTANCE DRILL: PASS" in result.stdout
        assert "0 failed" in result.stdout
