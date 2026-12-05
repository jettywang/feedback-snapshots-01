"""Local key inventory for JWKs imported from several team sources.

The inventory imports JSON Web Keys from one or more named registration
sources (for example a JWKS file served by team A and a single key handed
over by team B), inspects each key's *intended use* claims (``use`` and
``key_ops`` per :rfc:`7517`), and combines that with the purposes the local
operator has explicitly approved. Only keys that both advertise themselves
as signature keys *and* carry a local verification approval are offered to
the signature verification service, and every such candidate carries a
:class:`KeyProvenance` describing exactly where it came from.

The same ``kid`` may appear in more than one source. The first usable key
registered for a ``kid`` is adopted; later ones are retained as duplicates
and stay visible in the inventory report but are never handed to the
verification service, so the provenance of every adopted key is unambiguous.

Reports deliberately contain only public metadata. JWK members that hold
secret material (``d``, ``p``, ``q``, ``dp``, ``dq``, ``qi`` and the
symmetric ``k``) are never copied into a report or a provenance record.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .api_jwk import PyJWK, PyJWKSet
from .exceptions import KeyInventoryError, PyJWTError
from .types import JWKDict

#: Local purpose: the key may verify JWT signatures.
PURPOSE_VERIFY = "verify"
#: Local purpose: the key is reserved for another internal system.
PURPOSE_INTERNAL = "internal"

#: JWK ``use`` value marking a signature key (:rfc:`7517#section-4.2`).
USE_SIG = "sig"
#: JWK ``use`` value marking an encryption key.
USE_ENC = "enc"

# JWK members that carry secret key material and must never leave the
# inventory in a report or provenance record.
_PRIVATE_MEMBERS = frozenset(("d", "p", "q", "dp", "dq", "qi", "k"))
#: JWK members that are safe to publish because they are public metadata.
PUBLIC_MEMBERS = frozenset(
    ("kty", "use", "key_ops", "alg", "kid", "crv", "x", "y", "n", "e")
)

# Lifecycle statuses recorded for every imported key.
STATUS_ADOPTED = "adopted"
STATUS_DUPLICATE = "duplicate"
STATUS_NOT_APPROVED = "not_approved"
STATUS_USE_RESTRICTED = "use_restricted"
STATUS_MISSING_KID = "missing_kid"
STATUS_UNUSABLE = "unusable"


@dataclass(frozen=True)
class KeyClaimReport:
    """Result of inspecting a JWK's intended-use claims.

    The report never stores the JWK itself, so it cannot leak key material.
    """

    key_type: str | None
    key_id: str | None
    public_key_use: str | None
    key_ops: tuple[str, ...]
    allows_verify: bool
    contains_private_material: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class KeyProvenance:
    """Where an adopted key came from.

    Only public metadata is retained; no secret JWK member is ever copied.
    """

    source: str
    key_id: str | None
    material_type: str
    public_jwk: JWKDict


@dataclass
class InventoryEntry:
    """A single key as held by the inventory, with its classification."""

    provenance: KeyProvenance
    jwk: PyJWK | None
    status: str
    eligible: bool
    approved_purposes: tuple[str, ...]
    claim_report: KeyClaimReport | None
    reason: str
    # Set on entries hidden behind an adopted key with the same ``kid``.
    duplicate_of: KeyProvenance | None = field(default=None)


def _public_only(jwk_data: JWKDict) -> JWKDict:
    """Return a copy of *jwk_data* containing only public members."""
    return {
        member: value
        for member, value in jwk_data.items()
        if member in PUBLIC_MEMBERS
    }


def _has_private_material(jwk_data: JWKDict) -> bool:
    return any(member in jwk_data for member in _PRIVATE_MEMBERS)


def inspect_claims(jwk_data: JWKDict) -> KeyClaimReport:
    """Inspect the intended-use claims of a raw JWK dictionary.

    Applies the :rfc:`7517` rules for ``use`` and ``key_ops``:

    * ``use`` must be a single string; ``"sig"`` (or absent) permits signing
      and verification while ``"enc"`` (or any other value) does not.
    * ``key_ops`` must be a list of unique strings. The signature
      verification operations are ``"verify"`` and ``"verifyMac"``; the
      signing operations ``"sign"`` and ``"signMac"`` imply the matching
      verification use on a symmetric key.
    * When both are present they must be consistent, otherwise the key is
      treated as unusable for verification.

    :param jwk_data: The decoded JWK data.
    :returns: A :class:`KeyClaimReport` describing the key's claims.
    """
    key_type = jwk_data.get("kty")
    key_id = jwk_data.get("kid")
    use = jwk_data.get("use")
    raw_key_ops = jwk_data.get("key_ops")

    reasons: list[str] = []
    allows_verify = True

    if use is not None and not isinstance(use, str):
        allows_verify = False
        reasons.append("use must be a single string")
        use = None
    elif use is None:
        reasons.append("no use claim; signature use is permitted")
    elif use == USE_SIG:
        reasons.append("use is 'sig'")
    else:
        allows_verify = False
        reasons.append(f"use is {use!r}, not 'sig'")

    key_ops: tuple[str, ...] = ()
    key_ops_allows_verify: bool | None = None
    if raw_key_ops is not None:
        if not isinstance(raw_key_ops, list) or not all(
            isinstance(op, str) for op in raw_key_ops
        ):
            allows_verify = False
            reasons.append("key_ops must be a list of strings")
        elif len(set(raw_key_ops)) != len(raw_key_ops):
            allows_verify = False
            reasons.append("key_ops contains duplicate operations")
        else:
            key_ops = tuple(raw_key_ops)
            verify_ops = {"verify", "verifyMac", "sign", "signMac"}
            if key_ops:
                key_ops_allows_verify = any(op in verify_ops for op in key_ops)
                if not key_ops_allows_verify:
                    allows_verify = False
                    reasons.append(
                        "key_ops lists no signature verification operation"
                    )
                else:
                    reasons.append("key_ops permits signature verification")
            else:
                reasons.append("key_ops is empty")

    # RFC 7517: when both use and key_ops are present they must be consistent.
    if use is not None and key_ops_allows_verify is False:
        allows_verify = False
        reasons.append("use and key_ops are inconsistent")

    return KeyClaimReport(
        key_type=key_type,
        key_id=key_id,
        public_key_use=use,
        key_ops=key_ops,
        allows_verify=allows_verify,
        contains_private_material=_has_private_material(jwk_data),
        reasons=tuple(reasons),
    )


class KeyInventory:
    """Holds imported JWKs together with their local purpose approvals."""

    def __init__(
        self,
        approvals: dict[tuple[str, str], set[str]] | None = None,
    ) -> None:
        """Create an empty inventory.

        :param approvals: Optional mapping of ``(source, kid)`` to the set of
            locally approved purposes for that key. Approvals may also be
            added later with :meth:`approve`.
        """
        self._entries: list[InventoryEntry] = []
        self._approvals: dict[tuple[str, str], set[str]] = {
            key: set(purposes) for key, purposes in (approvals or {}).items()
        }

    def approve(self, source: str, kid: str, *purposes: str) -> None:
        """Record a local purpose approval for the key ``(source, kid)``.

        Calling it again adds further purposes rather than replacing them.
        """
        self._approvals.setdefault((source, kid), set()).update(purposes)

    def approved_purposes(self, source: str, kid: str) -> tuple[str, ...]:
        """Return the locally approved purposes for ``(source, kid)``."""
        return tuple(sorted(self._approvals.get((source, kid), set())))

    def register_jwk(
        self,
        source: str,
        jwk_data: JWKDict,
        material_type: str = "single",
    ) -> InventoryEntry:
        """Import a single JWK from a named registration source.

        Malformed or unsupported JWKs do not raise; they are recorded as
        ``unusable`` entries so the inventory report still accounts for them.

        :param source: The name of the registration source.
        :param jwk_data: The decoded JWK dictionary.
        :param material_type: Whether the key arrived as a ``"single"`` key
            or as a member of a ``"set"``.
        """
        claim_report = inspect_claims(jwk_data)
        provenance = KeyProvenance(
            source=source,
            key_id=claim_report.key_id,
            material_type=material_type,
            public_jwk=_public_only(jwk_data),
        )

        try:
            jwk = PyJWK.from_dict(jwk_data)
        except PyJWTError as error:
            entry = InventoryEntry(
                provenance=provenance,
                jwk=None,
                status=STATUS_UNUSABLE,
                eligible=False,
                approved_purposes=self._purposes_for(provenance),
                claim_report=claim_report,
                reason=f"unusable key: {error}",
            )
            self._entries.append(entry)
            return entry

        return self._classify(jwk, claim_report, provenance)

    def register_jwk_set(
        self,
        source: str,
        jwk_set: PyJWKSet | dict[str, Any],
    ) -> list[InventoryEntry]:
        """Import every key from a JWK Set sourced from *source*.

        Accepts either a parsed :class:`PyJWKSet` or the raw
        ``{"keys": [...]}`` payload. Using the raw payload preserves every
        member, including ones that :class:`PyJWKSet` would skip, so the
        inventory report can explain why each was or was not adopted.
        """
        if isinstance(jwk_set, PyJWKSet):
            raw_keys = [key.jwk_data for key in jwk_set.keys]
        elif isinstance(jwk_set, dict) and isinstance(
            jwk_set.get("keys"), list
        ):
            raw_keys = [
                member for member in jwk_set["keys"] if isinstance(member, dict)
            ]
        else:
            raise KeyInventoryError("A JWK Set must be a dict with a 'keys' list")

        return [
            self.register_jwk(source, key_data, material_type="set")
            for key_data in raw_keys
        ]

    def register_json(self, source: str, data: str | JWKDict) -> list[InventoryEntry]:
        """Import a single JWK or a whole JWK Set from JSON text or a dict.

        A payload containing a top-level ``keys`` list is treated as a JWK
        Set; anything else is treated as a single JWK.
        """
        payload = json.loads(data) if isinstance(data, str) else data
        if not isinstance(payload, dict):
            raise KeyInventoryError("JWK payload must be a JSON object")

        if "keys" in payload:
            return self.register_jwk_set(source, payload)
        return [self.register_jwk(source, payload, material_type="single")]

    def _purposes_for(self, provenance: KeyProvenance) -> tuple[str, ...]:
        if provenance.key_id is None:
            return ()
        return self.approved_purposes(provenance.source, provenance.key_id)

    def _adopted(self, kid: str) -> InventoryEntry | None:
        return next(
            (
                entry
                for entry in self._entries
                if entry.status == STATUS_ADOPTED and entry.provenance.key_id == kid
            ),
            None,
        )

    def _classify(
        self,
        jwk: PyJWK,
        claim_report: KeyClaimReport,
        provenance: KeyProvenance,
    ) -> InventoryEntry:
        approved = self._purposes_for(provenance)
        kid = provenance.key_id

        if kid is None:
            entry = self._entry(
                jwk, provenance, claim_report, approved,
                STATUS_MISSING_KID, False,
                "key has no kid and cannot be selected for verification",
            )
        else:
            adopted = self._adopted(kid)
            if adopted is not None:
                entry = self._entry(
                    jwk, provenance, claim_report, approved,
                    STATUS_DUPLICATE, False,
                    f"duplicate kid {kid!r}; the earlier registration stays adopted",
                )
                entry.duplicate_of = adopted.provenance
            elif PURPOSE_VERIFY not in approved:
                entry = self._entry(
                    jwk, provenance, claim_report, approved,
                    STATUS_NOT_APPROVED, False,
                    f"no local '{PURPOSE_VERIFY}' approval for "
                    f"{provenance.source!r}/{kid!r}",
                )
            elif not claim_report.allows_verify:
                entry = self._entry(
                    jwk, provenance, claim_report, approved,
                    STATUS_USE_RESTRICTED, False,
                    "key claims do not permit signature verification: "
                    + "; ".join(claim_report.reasons),
                )
            else:
                entry = self._entry(
                    jwk, provenance, claim_report, approved,
                    STATUS_ADOPTED, True,
                    "signature key with local verification approval",
                )

        self._entries.append(entry)
        return entry

    @staticmethod
    def _entry(
        jwk: PyJWK,
        provenance: KeyProvenance,
        claim_report: KeyClaimReport,
        approved: tuple[str, ...],
        status: str,
        eligible: bool,
        reason: str,
    ) -> InventoryEntry:
        return InventoryEntry(
            provenance=provenance,
            jwk=jwk,
            status=status,
            eligible=eligible,
            approved_purposes=approved,
            claim_report=claim_report,
            reason=reason,
        )

    def verification_candidates(self) -> list[InventoryEntry]:
        """Return all adopted keys eligible for signature verification."""
        return [entry for entry in self._entries if entry.eligible]

    def get_verification_candidate(self, kid: str) -> InventoryEntry:
        """Return the adopted verification candidate for *kid*.

        :raises KeyInventoryError: If no adopted, locally approved signature
            key matches *kid*. The error explains why the key is unavailable.
        """
        for entry in self._entries:
            if entry.provenance.key_id == kid:
                if entry.eligible:
                    return entry
                raise KeyInventoryError(
                    f"key {kid!r} is not available for verification: {entry.reason}"
                )
        raise KeyInventoryError(f"no key registered with kid {kid!r}")

    def entries(self) -> list[InventoryEntry]:
        """Return every imported entry, adopted or not."""
        return list(self._entries)

    def report(self) -> list[JWKDict]:
        """Return a redacted, JSON-safe inventory report.

        Only public JWK members are included; secret material is never
        copied. Each item explains the key's status, local approvals and the
        reason it was adopted or held back.
        """
        return [self._report_entry(entry) for entry in self._entries]

    def report_json(self, **kwargs: Any) -> str:
        """Serialize :meth:`report` to a JSON string."""
        return json.dumps(self.report(), **kwargs)

    def _report_entry(self, entry: InventoryEntry) -> JWKDict:
        provenance = entry.provenance
        report: JWKDict = {
            "kid": provenance.key_id,
            "source": provenance.source,
            "material_type": provenance.material_type,
            "status": entry.status,
            "eligible": entry.eligible,
            "approved_purposes": list(entry.approved_purposes),
            "reason": entry.reason,
            "public_jwk": provenance.public_jwk,
        }
        if entry.claim_report is not None:
            report["claims"] = {
                "kty": entry.claim_report.key_type,
                "use": entry.claim_report.public_key_use,
                "key_ops": list(entry.claim_report.key_ops),
                "allows_verify": entry.claim_report.allows_verify,
                "contains_private_material": (
                    entry.claim_report.contains_private_material
                ),
                "reasons": list(entry.claim_report.reasons),
            }
        if entry.duplicate_of is not None:
            report["duplicate_of"] = {
                "source": entry.duplicate_of.source,
                "kid": entry.duplicate_of.key_id,
            }
        return report
