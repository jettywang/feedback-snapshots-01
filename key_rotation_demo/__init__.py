"""Reviewable, crash-safe file-backed signing-key rotation demo.

The package implements a rotation update path on top of
``securesystemslib.storage.StorageBackendInterface`` and a runnable
end-to-end demonstration with staged failure recovery.
"""

from key_rotation_demo.rotation import (
    ActiveKeyState,
    FaultyStorageBackend,
    InMemoryBackend,
    KeyBridge,
    KeyRotationStore,
    RecoveryReport,
    RotationResult,
    RotationVerificationError,
    SimulatedInterruption,
)

__all__ = [
    "ActiveKeyState",
    "FaultyStorageBackend",
    "InMemoryBackend",
    "KeyBridge",
    "KeyRotationStore",
    "RecoveryReport",
    "RotationResult",
    "RotationVerificationError",
    "SimulatedInterruption",
]
