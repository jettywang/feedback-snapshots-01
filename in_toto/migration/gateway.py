# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Deployment-facing verification entry point for both attestation formats.

The :class:`MigrationGateway` is the single verification API callers use
while Metablock and DSSE coexist. The active
:class:`~in_toto.migration.status.VerificationMode` decides which formats
are accepted, and every verification returns an explicit
:class:`VerificationResult` whose status explains the outcome without
requiring callers to parse exceptions.
"""

import dataclasses

from securesystemslib.exceptions import (
    FormatError,
    UnverifiedSignatureError,
    VerificationError,
)

from in_toto.exceptions import (
    InvalidMetadata,
    SignatureVerificationError,
)
from in_toto.models.metadata import Metablock
from in_toto.migration.constants import FORMAT_DSSE, FORMAT_METABLOCK
from in_toto.migration.identity import canonical_json_id, content_id
from in_toto.migration.status import VerificationMode, VerificationStatus
from in_toto.migration.view import (
    MaterialView,
    load_material,
    parse_material,
)


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    """Structured outcome of verifying one material.

    Attributes:
        status: The machine-readable verification status.
        mode: The mode the gateway ran in.
        view: The :class:`MaterialView`, or ``None`` for malformed input.
        reason: Short human-readable explanation of ``status``.
        approving_keyids: Key IDs whose signatures actually verified.
        fallback_used: Whether the view came from the historical fallback
            policy rather than the active deployment policy.
        primary_status: When ``fallback_used`` is set, the status the
            active policy had assigned before falling back.
    """

    status: VerificationStatus
    mode: VerificationMode
    view: MaterialView | None
    reason: str
    approving_keyids: tuple = ()
    fallback_used: bool = False
    primary_status: VerificationStatus | None = None

    @property
    def accepted(self):
        """Whether the material is auto-accepted under the policy."""
        return self.status.accepted

    @property
    def requires_confirmation(self):
        """Whether an operator must confirm the material."""
        return self.status.requires_confirmation

    def explain(self):
        """One-line summary suitable for logs or a status table."""
        label = self.view.explain() if self.view else "<unparsable>"
        suffix = f" approving={list(self.approving_keyids)}"
        if self.fallback_used:
            suffix += (
                f" [fallback; primary policy said "
                f"{self.primary_status.value}]"
            )
        return f"{self.status.value}: {label} ({self.reason}){suffix}"


class VerificationRejection(Exception):
    """Raised by strict read helpers when a material is not accepted."""

    def __init__(self, result):
        self.result = result
        super().__init__(result.explain())


class MigrationConfirmationRequired(VerificationRejection):
    """Raised when a valid migration envelope still needs confirmation."""


def _normalize_key(key):
    """Accepts an in-toto key dict or an SSlibKey, returns a key dict."""
    if isinstance(key, dict):
        return dict(key)
    key_dict = key.to_dict()
    key_dict["keyid"] = key.keyid
    return key_dict


def _format_allowed(mode, envelope_format):
    if mode is VerificationMode.LEGACY_ONLY:
        return envelope_format == FORMAT_METABLOCK
    if mode is VerificationMode.DSSE_ONLY:
        return envelope_format == FORMAT_DSSE
    return True


def _verify_signatures(metadata, trust):
    """Verifies all signatures against trusted key dicts.

    Returns a ``(status, approving_keyids, reason)`` tuple.
    """
    if isinstance(metadata, Metablock):
        present = [sig["keyid"] for sig in metadata.signatures]
    else:
        present = list(metadata.signatures)

    matched = [keyid for keyid in present if keyid in trust]
    if not matched:
        return (
            VerificationStatus.UNTRUSTED_SIGNER,
            (),
            "no signature was made by a trusted key",
        )

    approved = []
    for keyid in matched:
        try:
            metadata.verify_signature(trust[keyid])
            approved.append(keyid)
        except (
            SignatureVerificationError,
            UnverifiedSignatureError,
            VerificationError,
        ):
            continue

    if not approved:
        return (
            VerificationStatus.SIGNATURE_INVALID,
            (),
            "trusted key found but its signature does not verify",
        )
    return VerificationStatus.VERIFIED, tuple(approved), "signature verified"


class MigrationGateway:
    """Verifies Metablock and DSSE materials under one deployment policy."""

    def __init__(
        self,
        mode,
        trusted_keys=None,
        roles=None,
        source_resolver=None,
        fallback_gateway=None,
    ):
        """Initializes the gateway.

        Arguments:
            mode: A :class:`VerificationMode` or its string value.
            trusted_keys: Iterable of trusted verification keys (in-toto
                key dicts or ``securesystemslib.signer.SSlibKey``).
            roles: Optional mapping of key ID to role label, surfaced in
                :class:`MaterialView` approval sources.
            source_resolver: Callable ``content_id -> Metablock | None``
                used to confirm reference-style migration statements.
            fallback_gateway: Optional gateway used by
                :meth:`read_or_fallback` for historical reads. Defaults
                to a DUAL-mode gateway sharing this trust store.
        """
        self.mode = (
            mode
            if isinstance(mode, VerificationMode)
            else VerificationMode(mode)
        )
        self.roles = dict(roles or {})
        self._trust = {}
        for key in trusted_keys or []:
            key_dict = _normalize_key(key)
            self._trust[key_dict["keyid"]] = key_dict
        self._source_resolver = source_resolver
        self._fallback_gateway = fallback_gateway

    @property
    def source_resolver(self):
        """Callable resolving migration source content IDs to records."""
        return self._source_resolver

    @source_resolver.setter
    def source_resolver(self, resolver):
        self._source_resolver = resolver

    def add_trusted_key(self, key, role=None):
        """Adds one trusted verification key, optionally with a role."""
        key_dict = _normalize_key(key)
        keyid = key_dict["keyid"]
        self._trust[keyid] = key_dict
        if role:
            self.roles[keyid] = role
        return self

    @property
    def fallback_gateway(self):
        """Lazily builds a DUAL-mode historical gateway sharing trust."""
        if self._fallback_gateway is None:
            self._fallback_gateway = MigrationGateway(
                VerificationMode.DUAL,
                trusted_keys=self._trust.values(),
                roles=self.roles,
                source_resolver=self._source_resolver,
            )
        return self._fallback_gateway

    def inspect_file(self, path):
        """Loads and verifies a material from disk."""
        try:
            view = load_material(path, roles=self.roles)
        except (InvalidMetadata, FormatError, ValueError, KeyError, TypeError):
            return self._malformed(
                "file matches neither supported format"
            )
        return self.inspect_view(view)

    def inspect_dict(self, data):
        """Verifies a material from its JSON/dict representation."""
        try:
            view = parse_material(data, roles=self.roles)
        except (InvalidMetadata, FormatError, ValueError, KeyError, TypeError):
            return self._malformed(
                "data matches neither supported format"
            )
        return self.inspect_view(view)

    def inspect_view(self, view):
        """Verifies an already-parsed :class:`MaterialView`."""
        if not _format_allowed(self.mode, view.envelope_format):
            return self._result(
                VerificationStatus.FORMAT_NOT_ALLOWED,
                view,
                f"format '{view.envelope_format}' is disabled in "
                f"mode '{self.mode.value}'",
            )

        status, approved, reason = _verify_signatures(
            view.metadata, self._trust
        )
        if status is not VerificationStatus.VERIFIED:
            return self._result(status, view, reason)

        if view.is_migration:
            confirmed, confirm_reason = self._confirm_migration(view)
            if not confirmed:
                return self._result(
                    VerificationStatus.MIGRATION_UNCONFIRMED,
                    view,
                    confirm_reason,
                    approved,
                )
            reason = f"signature verified and migration {confirm_reason}"

        return self._result(
            VerificationStatus.VERIFIED, view, reason, approved
        )

    def read(self, path):
        """Strict read: returns the view only when auto-accepted.

        Raises:
            MigrationConfirmationRequired: If a migration needs operator
                confirmation.
            VerificationRejection: For every other non-accepted status.
        """
        result = self.inspect_file(path)
        if result.accepted:
            return result.view
        if result.status is VerificationStatus.MIGRATION_UNCONFIRMED:
            raise MigrationConfirmationRequired(result)
        raise VerificationRejection(result)

    def read_or_fallback(self, path):
        """Reads under the active policy, falling back to historical policy.

        The fallback never silently promotes a rejected material: it only
        applies when the historical policy reaches a different, accepted
        verdict. In that case the returned result keeps
        :attr:`VerificationResult.fallback_used` set and records the
        original status in :attr:`VerificationResult.primary_status`.
        When the historical policy rejects the material as well, the
        original result is returned unchanged with no fallback marker.
        """
        result = self.inspect_file(path)
        if result.accepted:
            return result

        fallback = self.fallback_gateway.inspect_file(path)
        if not fallback.accepted or fallback.status == result.status:
            return result

        return dataclasses.replace(
            fallback,
            fallback_used=True,
            primary_status=result.status,
        )

    def confirm_migration(self, result, operator):
        """Records explicit operator confirmation of an unconfirmed migration.

        Confirmation does not rewrite the verification status; it produces
        a separate audit record documenting who accepted the residual risk
        and why the automatic check was inconclusive.
        """
        if (
            result.view is None
            or result.status
            is not VerificationStatus.MIGRATION_UNCONFIRMED
        ):
            raise ValueError(
                "confirm_migration requires a MIGRATION_UNCONFIRMED result"
            )
        return ConfirmationRecord(
            operator=operator,
            content_id=result.view.content_identifier,
            source_content_id=result.view.migration.source_content_id,
            reason=result.reason,
        )

    def _confirm_migration(self, view):
        """Checks the migration statement against its source Metablock."""
        statement = view.migration

        if view.envelope_format != FORMAT_DSSE:
            return False, "migration statement must be carried by DSSE"

        source = self._resolve_source(view)
        if source is None:
            return False, (
                "archived source Metablock "
                f"'{statement.source_content_id}' could not be confirmed"
            )

        if content_id(source) != statement.source_content_id:
            return False, "source content identifier mismatch"
        if canonical_json_id(source.to_dict()["signed"]) != (
            statement.source_payload_id
        ):
            return False, "source payload identifier mismatch"

        status, _, _ = _verify_signatures(source, self._trust)
        if status is not VerificationStatus.VERIFIED:
            return False, "source Metablock signature is not trusted"

        if not self._signatures_preserved(source, statement):
            return False, "original signatures were altered during migration"
        return True, "reference confirmed against archived Metablock"

    def _resolve_source(self, view):
        statement = view.migration
        if statement.source_record is not None:
            try:
                return Metablock.from_dict(statement.source_record)
            except (InvalidMetadata, FormatError, KeyError, TypeError):
                return None
        if self._source_resolver is None:
            return None
        return self._source_resolver(statement.source_content_id)

    @staticmethod
    def _signatures_preserved(source, statement):
        return source.signatures == statement.original_signatures

    def _malformed(self, reason):
        return self._result(
            VerificationStatus.MALFORMED, None, reason
        )

    def _result(self, status, view, reason, approving_keyids=()):
        return VerificationResult(
            status=status,
            mode=self.mode,
            view=view,
            reason=reason,
            approving_keyids=tuple(approving_keyids),
        )


@dataclasses.dataclass(frozen=True)
class ConfirmationRecord:
    """Audit record for an operator-confirmed migration."""

    operator: str
    content_id: str
    source_content_id: str
    reason: str
