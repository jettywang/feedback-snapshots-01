#!/usr/bin/env python3
"""End-to-end acceptance drill for the verified-claim field projection.

This script is the executable specification of the task's acceptance
scenario.  It uses only locally generated signing material (an Ed25519 key
created in-process with ``cryptography``) and the real PyJWT verification
entry point; it needs no network or external service.

Scenario covered
----------------
1. Two account claim sets with nested profiles, lists, explicit ``None``
   values and empty lists, plus reserved/private markers that must never
   reach the shared event bus.
2. The two signed results are produced in an interleaved
   sign-both / verify-both order from one local signing material.
3. Each verified result yields two views through ``jwt.projection``:
   * a PUBLIC event built from leaf-scoped paths (and approved list fields);
   * a RESTRICTED, read-only INTERNAL audit view built with an explicit
     whole-block approval of ``profile``.
4. Public events are published to a tiny in-process bus with another
   subscriber; the wire payloads are scanned for unapproved markers.
5. One outgoing public object is mutated (a nested leaf and a nested
   list).  The drill then checks that the other public output, the
   read-only internal view and the original verified payload keep their
   exact values and empty shapes, and that the two views of the same
   authentication carry identical correlation details.

Run:

    .venv/bin/python scripts/acceptance_field_projection.py

Exit code ``0`` means every check passed.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from jwt.projection import (  # noqa: E402
    IDENTITY_CLAIM_PATHS,
    ClaimProjector,
    ProjectionPolicy,
)

ISSUER = "accounts.example"
AUDIENCE = "internal-event-bus"
KID = "local-acceptance-ed25519"

#: Explicit allowlist for the public event on the shared bus.  Leaf paths
#: approve single fields; ``profile.tags`` / ``profile.aliases`` /
#: ``profile.interests`` approve list-valued fields as whole values.
PUBLIC_PATHS: tuple[str, ...] = (
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "account_status",
    "profile.display_name",
    "profile.nickname",
    "profile.avatar_url",
    "profile.tags",
    "profile.aliases",
    "profile.interests",
)

#: Explicit allowlist for the restricted internal audit view.
#: ``profile`` is a deliberate WHOLE-BLOCK approval (every nested field and
#: list inside the profile is copied); ``roles`` approves the top-level list.
INTERNAL_PATHS: tuple[str, ...] = (
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "account_status",
    "roles",
    "profile",
    "internal.clearance",
)


@dataclass
class CheckReport:
    passed: int = 0
    failures: list[str] = field(default_factory=list)

    def check(self, condition: bool, label: str, detail: str = "") -> bool:
        if condition:
            self.passed += 1
            print(f"  [PASS] {label}")
            return True
        self.failures.append(f"{label} {detail}".strip())
        print(f"  [FAIL] {label} {detail}".strip())
        return False

    def require(self, condition: bool, label: str, detail: str = "") -> None:
        if not self.check(condition, label, detail):
            raise AssertionError(f"required check failed: {label} {detail}")


class EventBus:
    """Minimal in-process publish/subscribe bus used by the drill."""

    def __init__(self) -> None:
        self._subscribers: list[tuple[str, Callable[[dict[str, Any]], None]]] = []
        self.wire_records: list[str] = []

    def subscribe(self, name: str, handler: Callable[[dict[str, Any]], None]) -> None:
        self._subscribers.append((name, handler))

    def publish(self, event: dict[str, Any]) -> list[str]:
        delivered = [name for name, _ in self._subscribers]
        for _, handler in self._subscribers:
            handler(event)
        return delivered


def build_claims(account: str, now: int) -> dict[str, Any]:
    """Build one verified-shaped account claim set with tricky shapes."""
    if account == "alice":
        return {
            "iss": ISSUER,
            "sub": "acct-alice-0001",
            "aud": [AUDIENCE, "audit-internal"],
            "iat": now - 120,
            "nbf": now - 120,
            "exp": now + 3600,
            "jti": "jti-alice-0001",
            "account_status": "active",
            "roles": ["member", "newsletter-admin"],
            "profile": {
                "display_name": "Alice Wang",
                "nickname": "Ali",
                "email": "alice.wang@example.com",
                "phone": "+86-138-0000-0001",
                "avatar_url": None,
                "tags": ["newsletter", "beta"],
                "aliases": [],
                "interests": ["security", "distributed-systems"],
                "address": {"city": "Shanghai", "street": "SECRET-ALICE-STREET-7q2"},
                "personal_id": "SECRET-ALICE-PERSONAL-ID-3k9",
                "ssn": "SECRET-ALICE-SSN-8t1",
                "reserved_note": "SECRET-ALICE-PROFILE-NOTE-5z8",
            },
            "bank": {"account_number": "SECRET-ALICE-BANK-2w6"},
            "password_hash": "SECRET-ALICE-PASSWORD-HASH-1p4",
            "internal": {"clearance": "L4", "note": "SECRET-ALICE-INTERNAL-NOTE-9m3"},
        }

    return {
        "iss": ISSUER,
        "sub": "acct-bob-0002",
        "aud": [AUDIENCE, "audit-internal"],
        "iat": now - 90,
        "nbf": now - 90,
        "exp": now + 3600,
        "jti": "jti-bob-0002",
        "account_status": "active",
        "roles": ["member"],
        "profile": {
            "display_name": "Bob Li",
            "nickname": None,
            "email": "bob.li@example.com",
            "phone": "+86-139-0000-0002",
            "avatar_url": "https://cdn.example.test/bob-avatar.png",
            "tags": [],
            "aliases": ["bob-the-builder"],
            "interests": ["python", "pyjwt"],
            "address": {"city": "Beijing", "street": "SECRET-BOB-STREET-4h7"},
            "personal_id": "SECRET-BOB-PERSONAL-ID-6m2",
            "ssn": "SECRET-BOB-SSN-2c5",
            "reserved_note": "SECRET-BOB-PROFILE-NOTE-8n4",
        },
        "bank": {"account_number": "SECRET-BOB-BANK-9d0"},
        "password_hash": "SECRET-BOB-PASSWORD-HASH-3q8",
        "internal": {"clearance": "L2", "note": "SECRET-BOB-INTERNAL-NOTE-1v6"},
    }


#: Every value that is not on the public allowlist and must never appear in
#: a public event or on the bus wire.
UNAPPROVED_MARKERS: dict[str, list[str]] = {
    "alice": [
        "SECRET-ALICE-STREET-7q2",
        "SECRET-ALICE-PERSONAL-ID-3k9",
        "SECRET-ALICE-SSN-8t1",
        "SECRET-ALICE-PROFILE-NOTE-5z8",
        "SECRET-ALICE-BANK-2w6",
        "SECRET-ALICE-PASSWORD-HASH-1p4",
        "SECRET-ALICE-INTERNAL-NOTE-9m3",
        "alice.wang@example.com",
        "+86-138-0000-0001",
    ],
    "bob": [
        "SECRET-BOB-STREET-4h7",
        "SECRET-BOB-PERSONAL-ID-6m2",
        "SECRET-BOB-SSN-2c5",
        "SECRET-BOB-PROFILE-NOTE-8n4",
        "SECRET-BOB-BANK-9d0",
        "SECRET-BOB-PASSWORD-HASH-3q8",
        "SECRET-BOB-INTERNAL-NOTE-1v6",
        "bob.li@example.com",
        "+86-139-0000-0002",
    ],
}

EXPECTED_PUBLIC_TOP_KEYS = {
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "account_status",
    "profile",
}
EXPECTED_PUBLIC_PROFILE_KEYS = {
    "display_name",
    "nickname",
    "avatar_url",
    "tags",
    "aliases",
    "interests",
}


def expect_type_error(
    report: CheckReport, label: str, action: Callable[[], Any]
) -> None:
    try:
        action()
    except TypeError:
        report.check(True, label)
    except Exception as exc:  # noqa: BLE001 - any other failure is a check failure
        report.check(
            False, label, f"expected TypeError, got {type(exc).__name__}: {exc}"
        )
    else:
        report.check(False, label, "mutation was accepted on a read-only view")


def run() -> int:
    report = CheckReport()
    print("== Field projection acceptance drill ==")

    # --- Local signing material -----------------------------------------
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    now = int(time.time())
    accounts = [
        ("alice", build_claims("alice", now)),
        ("bob", build_claims("bob", now)),
    ]

    # --- Interleaved generation of the two verified results --------------
    tokens: dict[str, str] = {}
    verified: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    for name, claims in accounts:  # interleave phase 1: issue both tokens
        tokens[name] = jwt.encode(
            claims,
            private_key,
            algorithm="EdDSA",
            headers={"kid": KID},
        )
        order.append(f"sign:{name}")

    for name, _ in accounts:  # interleave phase 2: verify both for real
        verified[name] = jwt.decode_complete(
            tokens[name],
            public_key,
            algorithms=["EdDSA"],
            audience=AUDIENCE,
            issuer=ISSUER,
        )
        order.append(f"verify:{name}")

    print("Interleaved order:", " -> ".join(order))
    report.require(
        order == ["sign:alice", "sign:bob", "verify:alice", "verify:bob"],
        "two results produced in interleaved sign/verify order",
    )

    for name, claims in accounts:
        result = verified[name]
        report.check(
            result["header"].get("alg") == "EdDSA"
            and result["header"].get("kid") == KID,
            f"[{name}] verified header carries algorithm and local kid",
        )
        report.check(
            result["payload"]["jti"] == claims["jti"],
            f"[{name}] real signature verification recovered the claims",
        )

    # --- One projector, two clearance levels ------------------------------
    projector = ClaimProjector(
        {
            "public-event": ProjectionPolicy(
                name="public-event",
                paths=PUBLIC_PATHS,
                event_type="account.profile.public",
            ),
            "internal-audit": ProjectionPolicy(
                name="internal-audit",
                paths=INTERNAL_PATHS,
                readonly=True,
                event_type="account.profile.internal",
            ),
        }
    )

    public_events: dict[str, dict[str, Any]] = {}
    internal_views: dict[str, Any] = {}
    for name, _ in accounts:  # interleave view construction per account
        public_events[name] = projector.project("public-event", verified[name])
        internal_views[name] = projector.project("internal-audit", verified[name])

    # --- Allowed entries and exact shape ----------------------------------
    alice_pub = public_events["alice"]
    bob_pub = public_events["bob"]
    alice_int = internal_views["alice"]
    bob_int = internal_views["bob"]
    alice_src = verified["alice"]["payload"]
    bob_src = verified["bob"]["payload"]

    report.check(
        set(alice_pub) == EXPECTED_PUBLIC_TOP_KEYS,
        "[alice] public event has exactly the approved top-level entries",
        f"got {sorted(alice_pub)}",
    )
    report.check(
        set(alice_pub["profile"]) == EXPECTED_PUBLIC_PROFILE_KEYS,
        "[alice] public profile has exactly the approved leaf/list entries",
        f"got {sorted(alice_pub['profile'])}",
    )
    report.check(
        set(bob_pub["profile"]) == EXPECTED_PUBLIC_PROFILE_KEYS,
        "[bob] public profile has exactly the approved leaf/list entries",
    )

    report.check(
        alice_pub["profile"]["display_name"] == "Alice Wang"
        and alice_pub["profile"]["nickname"] == "Ali"
        and alice_pub["profile"]["interests"] == ["security", "distributed-systems"],
        "[alice] approved leaf and list values match the verified claims",
    )
    report.check(
        bob_pub["profile"]["display_name"] == "Bob Li"
        and bob_pub["profile"]["aliases"] == ["bob-the-builder"]
        and bob_pub["profile"]["interests"] == ["python", "pyjwt"],
        "[bob] approved leaf and list values match the verified claims",
    )

    # --- Necessary empty states keep their actual shape -------------------
    report.check(
        alice_pub["profile"]["avatar_url"] is None,
        "[alice] approved null leaf stays JSON null (not dropped or falsy)",
    )
    report.check(
        bob_pub["profile"]["nickname"] is None,
        "[bob] approved null leaf stays JSON null",
    )
    report.check(
        alice_pub["profile"]["aliases"] == []
        and isinstance(alice_pub["profile"]["aliases"], list),
        "[alice] approved empty list stays an empty list",
    )
    report.check(
        bob_pub["profile"]["tags"] == []
        and isinstance(bob_pub["profile"]["tags"], list),
        "[bob] approved empty list stays an empty list",
    )
    report.check(
        alice_pub["profile"]["aliases"] is not alice_src["profile"]["aliases"]
        and alice_pub["profile"]["tags"] is not alice_src["profile"]["tags"],
        "[alice] projected lists are independent deep copies",
    )

    # --- Whole-block approval for the restricted internal view ------------
    report.check(
        alice_int["profile"]["personal_id"] == alice_src["profile"]["personal_id"]
        and alice_int["profile"]["address"]["street"]
        == alice_src["profile"]["address"]["street"]
        and alice_int["profile"]["ssn"] == alice_src["profile"]["ssn"],
        "[alice] internal view includes the whole approved profile block "
        "(nested leaves and lists)",
    )
    report.check(
        alice_int["roles"] == ["member", "newsletter-admin"]
        and alice_int["internal"]["clearance"] == "L4",
        "[alice] internal view includes approved top-level list and leaf",
    )
    report.check(
        bob_int["profile"]["personal_id"] == bob_src["profile"]["personal_id"]
        and bob_int["roles"] == ["member"]
        and bob_int["internal"]["clearance"] == "L2",
        "[bob] internal view includes the whole approved profile block",
    )

    # --- Same authentication details across both views and the result -----
    for name, pub, internal, source in (
        ("alice", alice_pub, alice_int, alice_src),
        ("bob", bob_pub, bob_int, bob_src),
    ):
        for claim in IDENTITY_CLAIM_PATHS:
            report.check(
                pub[claim] == source[claim] and internal[claim] == source[claim],
                f"[{name}] auth detail {claim!r} identical in verified "
                "payload, public event and internal view",
            )

    # --- Read-only internal audit view cannot be mutated -----------------
    expect_type_error(
        report,
        "[alice] read-only internal mapping rejects nested leaf assignment",
        lambda: alice_int["profile"].__setitem__("display_name", "X"),
    )
    expect_type_error(
        report,
        "[alice] read-only internal list rejects append",
        lambda: alice_int["roles"].append("intruder"),
    )
    expect_type_error(
        report,
        "[bob] read-only internal mapping rejects deletion",
        lambda: bob_int.__delitem__("sub"),
    )

    # --- Bus with other subscribers: only projected events travel ---------
    bus = EventBus()

    def wire_recorder(event: dict[str, Any]) -> None:
        bus.wire_records.append(json.dumps(event, ensure_ascii=False, sort_keys=True))

    received_by_analytics: list[dict[str, Any]] = []
    bus.subscribe("wire-json-recorder", wire_recorder)
    bus.subscribe("other-subscriber-analytics", received_by_analytics.append)

    for name, event in (("alice", alice_pub), ("bob", bob_pub)):
        envelope = {
            "event_type": "account.profile.public",
            "event_id": f"evt-{name}-0001",
            "authentication": {"jti": event["jti"], "sub": event["sub"]},
            "claims": event,
        }
        delivered = bus.publish(envelope)
        report.check(
            set(delivered) == {"wire-json-recorder", "other-subscriber-analytics"},
            f"[{name}] bus delivered the event to every other subscriber",
        )

    for name in ("alice", "bob"):
        public_wire = next(
            record for record in bus.wire_records if f"evt-{name}-0001" in record
        )
        for marker in UNAPPROVED_MARKERS[name]:
            report.check(
                marker not in public_wire,
                f"[{name}] unapproved marker absent from bus wire: {marker[:24]}...",
            )
        report.check(
            all(
                marker not in json.dumps(public_events[name], ensure_ascii=False)
                for marker in UNAPPROVED_MARKERS[name]
            ),
            f"[{name}] projected public object contains no unapproved value",
        )

    # --- Mutate one outgoing object, then prove isolation -----------------
    print("\n-- Mutating the alice public event (nested leaf + nested list) --")
    alice_pub["profile"]["display_name"] = "MUTATED-BY-BUS-SUBSCRIBER"
    alice_pub["profile"]["tags"].append("mutated-tag")
    alice_pub["profile"]["aliases"].append("mutated-alias")

    report.check(
        alice_pub["profile"]["display_name"] == "MUTATED-BY-BUS-SUBSCRIBER",
        "mutation is visible on the outgoing object itself",
    )
    report.check(
        alice_src["profile"]["display_name"] == "Alice Wang",
        "verified payload keeps the original display name after event mutation",
    )
    report.check(
        alice_src["profile"]["tags"] == ["newsletter", "beta"],
        "verified payload nested list keeps its original contents",
    )
    report.check(
        alice_src["profile"]["aliases"] == [],
        "verified payload empty list stays empty after event list mutation",
    )
    report.check(
        alice_int["profile"]["display_name"] == "Alice Wang"
        and alice_int["profile"]["tags"] == ["newsletter", "beta"]
        and alice_int["profile"]["aliases"] == [],
        "read-only internal audit view still holds the verified original values",
    )
    report.check(
        bob_pub["profile"]["display_name"] == "Bob Li"
        and bob_pub["profile"]["tags"] == []
        and bob_pub["profile"]["nickname"] is None,
        "the other public output keeps its own fields and empty states",
    )
    report.check(
        bob_int["profile"]["display_name"] == "Bob Li"
        and bob_src["profile"]["display_name"] == "Bob Li",
        "the second authentication result is unaffected by the first mutation",
    )

    # The captured bus wires were serialized before the mutation and must
    # carry the original approved values.
    alice_wire = next(r for r in bus.wire_records if "evt-alice-0001" in r)
    report.check(
        "Alice Wang" in alice_wire and "MUTATED-BY-BUS-SUBSCRIBER" not in alice_wire,
        "serialized bus wire keeps the published (pre-mutation) event",
    )

    print("\n-- Sample public event (alice) --")
    print(json.dumps(alice_pub, indent=2, ensure_ascii=False))
    print("\n-- Sample restricted internal view (alice, read-only) --")
    print(json.dumps(alice_int, indent=2, ensure_ascii=False, default=dict))

    print(f"\n== {report.passed} checks passed, {len(report.failures)} failed ==")
    if report.failures:
        for failure in report.failures:
            print(f"  FAILED: {failure}")
        print("ACCEPTANCE DRILL: FAIL")
        return 1
    print("ACCEPTANCE DRILL: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
