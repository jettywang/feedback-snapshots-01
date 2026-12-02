"""In-memory hardware signing service model with a PKCS#11 protocol shim.

This module models the small slice of the PKCS#11 API that
``securesystemslib.signer._hsm_signer.HSMSigner`` uses to recover a signer
from an existing hardware handle, export the current public key and produce
ECDSA signatures.  The model is fully in-process: keys are real
``cryptography`` EC keys (deterministically derived from the seed stored in
a fake hardware-state record) and signatures are real ECDSA signatures.

The :func:`install_pkcs11_shim` helper registers a fake ``pkcs11`` package in
``sys.modules`` *before* ``securesystemslib.signer._hsm_signer`` is imported.
The unmodified library code then drives the memory model through the exact
same calls it would make against python-pkcs11/SoftHSM/YubiKey:

* ``pkcs11.lib(path).get_token(token_label=..., token_flags=...)``
* ``token.open(user_pin=...)`` context manager
* ``session.get_key(ObjectClass, KeyType.EC, id=...)``
* ``pkcs11.util.biginteger`` / ``pkcs11.util.ec.encode_ec_public_key`` /
  ``encode_ecdsa_signature``
* ``key.sign(digest, mechanism=Mechanism.ECDSA)``

The fault counters on :class:`MemoryToken` model short-lived backend
unavailability (a positive counter fails the next N identity/key lookups
and then recovers; a negative value means "unavailable for the whole
record").
"""

from __future__ import annotations

import hashlib
import importlib
import os
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

# Standard curve orders (the cryptography curve objects expose key_size but
# not the group order). Used only to derive deterministic scalar keys from
# the fake-state seeds.
_EC_ORDERS = {
    256: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    384: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
}

SUPPORTED_CURVES = ("SECP256R1", "SECP384R1")


class MemoryHsmError(Exception):
    """Base class for the in-memory hardware service model."""


class ModelNoSuchToken(MemoryHsmError):
    """Raised when no in-memory token matches the requested label."""


class ModelMultipleTokens(MemoryHsmError):
    """Raised when a label-less lookup matches more than one token."""


class ModelNoSuchKey(MemoryHsmError):
    """Raised when the requested key id does not exist on the token."""


class ModelMultipleObjects(MemoryHsmError):
    """Raised when a key lookup matches more than one object."""


class HardwareUnavailable(MemoryHsmError):
    """The modelled hardware backend cannot currently return key material.

    This stands in for PKCS#11 device errors / a temporarily unreachable
    hardware service. Callers that reconcile public-key identity should
    treat it as "result pending verification", never as a key match or
    mismatch.
    """


def derive_ec_private(seed: str, curve_name: str = "SECP256R1") -> ec.EllipticCurvePrivateKey:
    """Derive a deterministic EC private key from a fake-device seed string."""
    if curve_name not in SUPPORTED_CURVES:
        raise ValueError(f"unsupported modelled curve {curve_name!r}")
    curve_cls = getattr(ec, curve_name)
    curve = curve_cls()
    order = _EC_ORDERS[curve.key_size]
    digest = (
        hashlib.sha256(seed.encode("utf-8")).digest()
        if curve.key_size == 256
        else hashlib.sha512(seed.encode("utf-8")).digest()
    )
    scalar = (int.from_bytes(digest, "big") % (order - 1)) + 1
    return ec.derive_private_key(scalar, curve)


def public_pem(public_key: ec.EllipticCurvePublicKey) -> str:
    return public_key.public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def spki_der(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )


def spki_sha256_hex(public_key: ec.EllipticCurvePublicKey) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo: a transport-level key fingerprint."""
    return hashlib.sha256(spki_der(public_key)).hexdigest()


@dataclass
class MemoryKey:
    """A modelled EC key pair living on a fake token (private material never
    leaves the in-memory model)."""

    keyid: int
    private_key: ec.EllipticCurvePrivateKey
    label: str = "ec-key"

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self.private_key.public_key()

    @property
    def curve_name(self) -> str:
        return self.private_key.curve.name

    @property
    def hash_algorithm(self) -> hashes.HashAlgorithm:
        return (
            hashes.SHA256()
            if self.private_key.curve.key_size == 256
            else hashes.SHA384()
        )

    @property
    def raw_signature_width(self) -> int:
        return self.private_key.curve.key_size // 8

    def sign_prehashed_digest(self, digest: bytes) -> bytes:
        """Sign an already-hashed digest and return PKCS#11-style raw r||s."""
        der_signature = self.private_key.sign(
            digest, ec.ECDSA(Prehashed(self.hash_algorithm))
        )
        r, s = decode_dss_signature(der_signature)
        width = self.raw_signature_width
        return r.to_bytes(width, "big") + s.to_bytes(width, "big")


@dataclass
class MemoryToken:
    """A modelled PKCS#11 token (smart card / HSM) with its key slots."""

    label: str
    pin: str
    serial: str
    keys: dict[int, MemoryKey] = field(default_factory=dict)
    # Positive N: the next N public-key reads fail with HardwareUnavailable.
    # Negative: every public-key read fails (persistent unconfirmed state).
    identity_read_failures: int = 0
    # Positive N / negative: same for private-key lookups used by signing.
    private_lookup_failures: int = 0
    audit: list[dict[str, Any]] = field(default_factory=list)

    def audit_event(self, operation: str, **detail: Any) -> None:
        self.audit.append(
            {
                "at": datetime.now(UTC).isoformat(),
                "operation": operation,
                **detail,
            }
        )

    def _consume_fault(self, attribute: str) -> bool:
        remaining = int(getattr(self, attribute))
        if remaining < 0:
            return True
        if remaining > 0:
            setattr(self, attribute, remaining - 1)
            return True
        return False


@dataclass
class MemoryHsmService:
    """The in-memory hardware service: a collection of modelled tokens."""

    tokens: dict[str, MemoryToken] = field(default_factory=dict)

    def add_token(self, token: MemoryToken) -> None:
        self.tokens[token.label] = token

    def get_token(self, label: str | None = None) -> MemoryToken:
        if label is None:
            if len(self.tokens) != 1:
                raise ModelMultipleTokens(
                    f"expected exactly one modelled token, found {len(self.tokens)}"
                )
            return next(iter(self.tokens.values()))
        try:
            return self.tokens[label]
        except KeyError as exc:
            raise ModelNoSuchToken(
                f"no in-memory PKCS#11 token with label {label!r}"
            ) from exc

    @classmethod
    def from_state_record(cls, state: dict[str, Any]) -> MemoryHsmService:
        """Build a service instance from one fake-hardware state record.

        The state record is the deliverable description of a fake hardware
        state (JSON). Key public PEMs embedded in the record are verified
        against the deterministic keys derived from their seeds so that the
        record and the running model cannot silently diverge.
        """
        token_config = state["token"]
        faults = state.get("faults", {})
        token = MemoryToken(
            label=token_config["label"],
            pin=token_config.get("pin", ""),
            serial=token_config.get("serial", ""),
            identity_read_failures=int(
                faults.get("identity_read_failures", 0)
            ),
            private_lookup_failures=int(
                faults.get(
                    "private_lookup_failures",
                    faults.get("key_lookup_failures", 0),
                )
            ),
        )

        for entry in state.get("keys", []):
            curve_name = entry.get("curve", "SECP256R1")
            private_key = derive_ec_private(entry["seed"], curve_name)
            expected_pem = entry.get("public_key_pem")
            if expected_pem:
                actual_pem = public_pem(private_key.public_key())
                if actual_pem.strip() != expected_pem.strip():
                    raise ValueError(
                        f"state {state.get('state_id')!r} keyid {entry['keyid']}: "
                        "recorded public key does not match deterministic seed"
                    )
            token.keys[int(entry["keyid"])] = MemoryKey(
                keyid=int(entry["keyid"]),
                private_key=private_key,
                label=entry.get("label", f"ec-key-{entry['keyid']}"),
            )

        service = cls()
        service.add_token(token)
        return service


# ---------------------------------------------------------------------------
# Minimal fake pkcs11 package implementing the surface used by HSMSigner.
# ---------------------------------------------------------------------------


class _FakeTokenFlag:
    TOKEN_INITIALIZED = 0x00000001


class _FakeObjectClass:
    PUBLIC_KEY = "PUBLIC_KEY"
    PRIVATE_KEY = "PRIVATE_KEY"


class _FakeKeyType:
    EC = "EC"


class _FakeMechanism:
    ECDSA = "ECDSA"


class FakePublicKey:
    """Stand-in for ``pkcs11.PublicKey``."""

    def __init__(self, memory_key: MemoryKey) -> None:
        self._memory_key = memory_key


class FakeSignMixin:
    """Stand-in for ``pkcs11.SignMixin`` (private signing objects)."""

    def sign(self, digest: bytes, mechanism: Any = None) -> bytes:
        raw = self._memory_key.sign_prehashed_digest(digest)
        if getattr(self, "_token", None) is not None:
            self._token.audit_event(
                "pkcs11.sign", keyid=self._memory_key.keyid, mechanism="ECDSA"
            )
        return raw


class FakePrivateKey(FakeSignMixin):
    def __init__(self, memory_key: MemoryKey, token: MemoryToken) -> None:
        self._memory_key = memory_key
        self._token = token


class _FakeSession:
    def __init__(self, token: MemoryToken, user_pin: str | None) -> None:
        self._token = token
        self._user_pin = user_pin

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def get_key(
        self,
        object_class: str,
        key_type: str,
        id: bytes | None = None,  # - mirrors pkcs11 API
    ) -> Any:
        keyid = int.from_bytes(id, "big") if id is not None else None
        self._token.audit_event(
            "pkcs11.get_key",
            object_class=object_class,
            key_type=key_type,
            keyid=keyid,
        )

        if object_class == _FakeObjectClass.PUBLIC_KEY:
            if self._token._consume_fault("identity_read_failures"):
                raise HardwareUnavailable(
                    "in-memory HSM: current public key cannot be read "
                    "(simulated PKCS#11 device error / service outage)"
                )
        elif object_class == _FakeObjectClass.PRIVATE_KEY:
            if self._token._consume_fault("private_lookup_failures"):
                raise HardwareUnavailable(
                    "in-memory HSM: signing key object cannot be opened "
                    "(simulated PKCS#11 device error / service outage)"
                )

        memory_key = self._token.keys.get(keyid if keyid is not None else -1)
        if memory_key is None:
            raise ModelNoSuchKey(
                f"could not find ECDSA key with id={keyid} on token "
                f"{self._token.label!r}"
            )

        if object_class == _FakeObjectClass.PUBLIC_KEY:
            return FakePublicKey(memory_key)
        return FakePrivateKey(memory_key, self._token)


class _FakeTokenHandle:
    def __init__(self, token: MemoryToken) -> None:
        self._token = token
        self.label = token.label

    def open(self, rw: bool = False, user_pin: str | None = None) -> _FakeSession:
        self._token.audit_event(
            "pkcs11.open", rw=rw, authenticated=user_pin is not None
        )
        if user_pin is not None and user_pin != self._token.pin:
            raise MemoryHsmError(
                f"incorrect PIN for in-memory token {self._token.label!r}"
            )
        return _FakeSession(self._token, user_pin)


class _ServiceHolder:
    def __init__(self) -> None:
        self.current: MemoryHsmService | None = None


_HOLDER = _ServiceHolder()
_SHIM_MODULES: dict[str, types.ModuleType] | None = None


def _fake_lib(_lib_path: str) -> _FakeLib:
    return _FakeLib(_HOLDER)


class _FakeLib:
    def __init__(self, holder: _ServiceHolder) -> None:
        self._holder = holder

    def get_token(
        self, token_label: str | None = None, token_flags: Any = None
    ) -> _FakeTokenHandle:
        service = self._holder.current
        if service is None:
            raise HardwareUnavailable(
                "no in-memory hardware service is currently installed"
            )
        token = service.get_token(token_label)
        return _FakeTokenHandle(token)


def _biginteger(keyid: int) -> bytes:
    return int(keyid).to_bytes(max(1, (int(keyid).bit_length() + 7) // 8), "big")


def _encode_ec_public_key(pkcs11_key: FakePublicKey) -> bytes:
    return spki_der(pkcs11_key._memory_key.public_key)


def _encode_ecdsa_signature(raw_signature: bytes) -> bytes:
    half = len(raw_signature) // 2
    r = int.from_bytes(raw_signature[:half], "big")
    s = int.from_bytes(raw_signature[half:], "big")
    return encode_dss_signature(r, s)


def _build_shim_modules() -> dict[str, types.ModuleType]:
    pkcs11_module = types.ModuleType("pkcs11")
    pkcs11_module.lib = _fake_lib
    pkcs11_module.TokenFlag = _FakeTokenFlag
    pkcs11_module.ObjectClass = _FakeObjectClass
    pkcs11_module.KeyType = _FakeKeyType
    pkcs11_module.Mechanism = _FakeMechanism
    pkcs11_module.PublicKey = FakePublicKey
    pkcs11_module.SignMixin = FakeSignMixin

    exceptions_module = types.ModuleType("pkcs11.exceptions")
    exceptions_module.NoSuchToken = ModelNoSuchToken
    exceptions_module.MultipleTokensReturned = ModelMultipleTokens
    exceptions_module.NoSuchKey = ModelNoSuchKey
    exceptions_module.MultipleObjectsReturned = ModelMultipleObjects
    exceptions_module.HardwareUnavailable = HardwareUnavailable

    util_module = types.ModuleType("pkcs11.util")
    util_module.biginteger = _biginteger

    ec_module = types.ModuleType("pkcs11.util.ec")
    ec_module.encode_ec_public_key = _encode_ec_public_key
    ec_module.encode_ecdsa_signature = _encode_ecdsa_signature

    util_module.ec = ec_module
    pkcs11_module.exceptions = exceptions_module
    pkcs11_module.util = util_module

    return {
        "pkcs11": pkcs11_module,
        "pkcs11.exceptions": exceptions_module,
        "pkcs11.util": util_module,
        "pkcs11.util.ec": ec_module,
    }


def _reload_hsm_signer_if_needed() -> None:
    """Reload the real HSMSigner module if it imported before the shim.

    In the normal entry points the shim is installed before
    ``securesystemslib.signer`` is imported, so this is only a safety net
    for test processes where the library was imported earlier.
    """
    hsm_module = sys.modules.get("securesystemslib.signer._hsm_signer")
    if hsm_module is None:
        return
    if getattr(hsm_module, "PKCS11_IMPORT_ERROR", None) is None:
        return
    importlib.reload(hsm_module)
    try:
        from securesystemslib.signer import SIGNER_FOR_URI_SCHEME

        SIGNER_FOR_URI_SCHEME["hsm"] = hsm_module.HSMSigner
    except Exception:  # pragma: no cover - defensive only
        return


def install_pkcs11_shim(
    service: MemoryHsmService | None = None,
) -> types.ModuleType:
    """Install the in-memory ``pkcs11`` shim and optionally bind a service.

    The shim modules are registered once and reused; switching the active
    service (one per fake hardware state) only updates the holder.
    """
    global _SHIM_MODULES
    if service is not None:
        _HOLDER.current = service

    if _SHIM_MODULES is None:
        _SHIM_MODULES = _build_shim_modules()
        sys.modules.update(_SHIM_MODULES)
        _reload_hsm_signer_if_needed()

    return sys.modules["pkcs11"]


@contextmanager
def pykcs11lib_env(
    lib_path: str = "memory://in-memory-hsm",
) -> Iterator[None]:
    """Temporarily set ``PYKCS11LIB`` (read by the real HSMSigner) and restore."""
    old_value = os.environ.get("PYKCS11LIB")
    os.environ["PYKCS11LIB"] = lib_path
    try:
        yield
    finally:
        if old_value is None:
            os.environ.pop("PYKCS11LIB", None)
        else:
            os.environ["PYKCS11LIB"] = old_value
