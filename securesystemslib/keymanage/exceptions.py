"""Exceptions raised by the key management (purpose and policy) layer.

All names end in ``Error`` to match the convention used in
:mod:`securesystemslib.exceptions`.
"""

from __future__ import annotations


class KeyManagementError(Exception):
    """Base class for all key management errors."""


class KeyPolicyError(KeyManagementError):
    """A key policy or purpose record is malformed or inconsistent."""


class IdentityMismatchError(KeyManagementError):
    """Two records claimed the same identity but hold different key material."""


class PurposeApprovalError(KeyManagementError):
    """A purpose change was applied without the required approval."""


class MigrationError(KeyManagementError):
    """A configuration cannot be migrated into a policy-bearing record."""
