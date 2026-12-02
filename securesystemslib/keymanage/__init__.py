"""Key management: purpose, permissions and maintenance metadata for public keys.

This layer builds on :mod:`securesystemslib.signer` without changing how
signatures are verified. Identity is always derived from the actual public key
material, while security purpose, permissions and maintainer annotations are
kept as verification-irrelevant metadata. Purpose changes are versioned and
carry their own approval trail; annotation-only edits do not.

Typical flow::

    from securesystemslib.keymanage import (
        KeyStore, KeyRecord, MigrationPlan, PurposeRequest,
        build_migration_plan, confirm_migration,
    )
"""

# ruff: noqa: F401
from securesystemslib.keymanage._migration import (
    ChangeKind,
    MigrationPlan,
    PurposeRequest,
    build_migration_plan,
    confirm_migration,
)
from securesystemslib.keymanage._models import (
    ALL_PERMISSIONS,
    PERM_ROTATE,
    PERM_SIGN,
    PERM_VERIFY,
    POLICY_FIELD,
    KeyPolicy,
    KeyRecord,
    PurposeVersion,
    default_permissions_for,
    key_identity,
    utc_now_iso,
)
from securesystemslib.keymanage._store import (
    KeyStore,
    load_legacy_key,
    preserve_extensions,
    strip_policy,
)
from securesystemslib.keymanage.exceptions import (
    IdentityMismatchError,
    KeyManagementError,
    KeyPolicyError,
    MigrationError,
    PurposeApprovalError,
)

__all__ = [
    "ALL_PERMISSIONS",
    "ChangeKind",
    "IdentityMismatchError",
    "KeyManagementError",
    "KeyPolicy",
    "KeyPolicyError",
    "KeyRecord",
    "KeyStore",
    "MigrationError",
    "MigrationPlan",
    "PERM_ROTATE",
    "PERM_SIGN",
    "PERM_VERIFY",
    "POLICY_FIELD",
    "PurposeApprovalError",
    "PurposeRequest",
    "PurposeVersion",
    "build_migration_plan",
    "confirm_migration",
    "default_permissions_for",
    "key_identity",
    "load_legacy_key",
    "preserve_extensions",
    "strip_policy",
    "utc_now_iso",
]
