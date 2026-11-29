"""Rotatable JWK directory with public-only export.

A JOSE deployment usually keeps two very different things in one place:

- keys that may **sign** (they hold private material), and
- keys imported only to **verify** results produced elsewhere (public only).

Both kinds live in an internal :class:`JWKSet`.  What is handed to
verifiers is a :class:`PublicJWKSet` snapshot produced by
:meth:`JWKSet.export`.

Export boundary
---------------

The export is deliberately narrow:

- every stored entry is exported, including keys with
  :data:`KeyStatus.RETIRED` status, so results signed before a rotation
  remain verifiable;
- each exported entry carries its approval status (``"current"`` or
  ``"retired"``), so new material can be audited without access to the
  internal store;
- only the public part of a key is exported; private members are never
  written, and symmetric (``oct``) keys are rejected because their
  "public" form is the secret itself;
- exporting returns a new immutable snapshot and does not modify the
  internal entries or any snapshot produced earlier.

Retired keys remain usable for verification but are never selected for
signing.  Each :meth:`JWKSet.export` call is a point-in-time snapshot;
later additions and retirements do not change snapshots that were
already issued.
"""

import enum
import json
from collections.abc import Mapping as ABCMapping, Sequence as ABCSequence
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from josepy import errors, json_util, jwk


class KeyStatus(str, enum.Enum):
    """Approval status of a key in a published directory.

    :cvar CURRENT: the key is approved and, if it holds private material,
        may be used for signing.
    :cvar RETIRED: the key was approved in the past.  It is still
        published so previously issued signatures can be verified, but
        new signatures must not use it.
    """

    CURRENT = "current"
    RETIRED = "retired"


#: JWK members that carry private or symmetric key material.
PRIVATE_MEMBERS = frozenset(("d", "p", "q", "dp", "dq", "qi", "oth", "k"))


def derive_kid(key: jwk.JWK) -> str:
    """Derive an RFC 7638 thumbprint-based key id."""
    return json_util.encode_b64jose(key.thumbprint())


def is_private_key(key: jwk.JWK) -> bool:
    """Return whether ``key`` contains secret material.

    Symmetric (``oct``) keys are treated as private: their
    :meth:`~josepy.jwk.JWK.public_key` representation is the secret
    itself, so they can never be published.
    """
    if isinstance(key, jwk.JWKOct):
        return True
    wrapped = getattr(key.key, "_wrapped", key.key)
    return hasattr(wrapped, "private_bytes")


def is_symmetric(key: jwk.JWK) -> bool:
    """Return whether ``key`` is a symmetric key with no public form."""
    return isinstance(key, jwk.JWKOct)


def _ensure_public(key: jwk.JWK) -> None:
    if is_private_key(key):
        raise errors.SerializationError(
            "Refusing to publish a key with private material ({0})".format(
                type(key).__name__
            )
        )


@dataclass(frozen=True)
class DirectoryKey:
    """An entry in the internal directory.

    :ivar str kid: Key id.
    :ivar JWK jwk: The key as stored.  It may contain private material.
    :ivar KeyStatus status: Current or retired approval status.
    """

    kid: str
    jwk: jwk.JWK
    status: KeyStatus = KeyStatus.CURRENT

    def __post_init__(self) -> None:
        if not self.kid:
            raise ValueError("kid must not be empty")
        if not isinstance(self.status, KeyStatus):
            object.__setattr__(self, "status", KeyStatus(self.status))

    @property
    def can_sign(self) -> bool:
        """Only current entries holding private material may sign."""
        return self.status is KeyStatus.CURRENT and is_private_key(self.jwk)


@dataclass(frozen=True)
class PublicDirectoryKey:
    """An entry in an exported, public-only directory.

    Construction rejects keys carrying private or symmetric material, so
    a :class:`PublicJWKSet` can never hold secret bytes.

    :ivar str kid: Key id.
    :ivar JWK jwk: Public key only.
    :ivar KeyStatus status: Approval status at export time.
    """

    kid: str
    jwk: jwk.JWK
    status: KeyStatus = KeyStatus.CURRENT

    def __post_init__(self) -> None:
        if not self.kid:
            raise ValueError("kid must not be empty")
        if not isinstance(self.status, KeyStatus):
            object.__setattr__(self, "status", KeyStatus(self.status))
        _ensure_public(self.jwk)

    @property
    def approved(self) -> bool:
        """Both current and retired keys were approved."""
        return self.status in (KeyStatus.CURRENT, KeyStatus.RETIRED)

    def to_json(self) -> Dict[str, Any]:
        """Serialize the public key together with its status."""
        jobj = dict(self.jwk.to_json())
        jobj["kid"] = self.kid
        jobj["status"] = self.status.value
        return jobj

    @classmethod
    def from_json(cls, jobj: Mapping[str, Any]) -> "PublicDirectoryKey":
        """Deserialize and reject any private members."""
        for member in PRIVATE_MEMBERS.intersection(jobj):
            raise errors.DeserializationError(
                "Public directory entry contains private member {0!r}".format(member)
            )
        if "kid" not in jobj:
            raise errors.DeserializationError("Public directory entry is missing 'kid'")
        if "status" not in jobj:
            raise errors.DeserializationError("Public directory entry is missing 'status'")
        try:
            status = KeyStatus(jobj["status"])
        except ValueError:
            raise errors.DeserializationError(
                "Unknown key status: {0!r}".format(jobj["status"])
            )
        key = jwk.JWK.from_json(jobj)
        return cls(kid=jobj["kid"], jwk=key, status=status)


@dataclass(frozen=True)
class JWKSet:
    """Internal, rotatable directory of signing and verification keys.

    This object is the **private** side: entries may contain private key
    material.  It is intentionally not JSON serializable; call
    :meth:`export` to obtain the artifact that may be distributed.

    :ivar entries: Stored directory entries.
    """

    entries: Tuple[DirectoryKey, ...] = ()

    def __post_init__(self) -> None:
        entries = tuple(self.entries)
        kids = [entry.kid for entry in entries]
        if len(kids) != len(set(kids)):
            raise ValueError("Duplicate kid in directory")
        object.__setattr__(self, "entries", entries)

    def __iter__(self) -> Iterator[DirectoryKey]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, kid: str) -> Optional[DirectoryKey]:
        """Look up an entry by key id."""
        for entry in self.entries:
            if entry.kid == kid:
                return entry
        return None

    @property
    def current(self) -> Tuple[DirectoryKey, ...]:
        """Entries whose status is current."""
        return tuple(entry for entry in self.entries if entry.status is KeyStatus.CURRENT)

    @property
    def retired(self) -> Tuple[DirectoryKey, ...]:
        """Entries whose status is retired."""
        return tuple(entry for entry in self.entries if entry.status is KeyStatus.RETIRED)

    def add(
        self,
        key: jwk.JWK,
        kid: Optional[str] = None,
        status: KeyStatus = KeyStatus.CURRENT,
    ) -> "JWKSet":
        """Return a new directory with ``key`` added.

        The stored key object is kept by reference; it is never modified.
        The default ``kid`` is the key's RFC 7638 thumbprint.

        :raises ValueError: if ``kid`` is already present.
        """
        kid = derive_kid(key) if kid is None else kid
        if self.get(kid) is not None:
            raise ValueError("Duplicate kid in directory: {0}".format(kid))
        return JWKSet(self.entries + (DirectoryKey(kid=kid, jwk=key, status=status),))

    def retire(self, kid: str) -> "JWKSet":
        """Return a new directory with ``kid`` marked retired.

        Retiring an already retired key is a no-op.  Retired entries stay
        in the directory and continue to be exported for verification.

        :raises josepy.errors.Error: if ``kid`` is unknown.
        """
        entry = self.get(kid)
        if entry is None:
            raise errors.Error("Unknown kid: {0}".format(kid))
        if entry.status is KeyStatus.RETIRED:
            return self
        updated = replace(entry, status=KeyStatus.RETIRED)
        return JWKSet(tuple(updated if item.kid == kid else item for item in self.entries))

    def signing_entry(self, kid: Optional[str] = None) -> DirectoryKey:
        """Select the entry to sign with.

        Retired entries are never eligible.  When ``kid`` is omitted there
        must be exactly one current entry holding private material.

        :raises josepy.errors.Error: if no single eligible entry exists.
        """
        if kid is not None:
            entry = self.get(kid)
            if entry is None:
                raise errors.Error("Unknown kid: {0}".format(kid))
            if not entry.can_sign:
                raise errors.Error(
                    "Key {0} is not eligible for signing (status={1}, private={2})".format(
                        kid, entry.status.value, is_private_key(entry.jwk)
                    )
                )
            return entry

        candidates = [entry for entry in self.entries if entry.can_sign]
        if len(candidates) != 1:
            raise errors.Error(
                "Expected exactly one current signing key, found {0}; pass kid explicitly".format(
                    len(candidates)
                )
            )
        return candidates[0]

    def sign(self, payload: bytes, alg: Any, kid: Optional[str] = None, **kwargs: Any) -> Any:
        """Sign ``payload`` with a current key.

        The ``kid`` header is set (and protected) by default, so verifiers
        resolve the key from the published directory rather than from an
        embedded ``jwk`` header.  Pass ``protect`` explicitly to override
        which headers are covered, or ``include_jwk=True`` to embed the
        public key in the signature.
        """
        entry = self.signing_entry(kid)
        headers = dict(kwargs)
        headers.setdefault("kid", entry.kid)
        headers.setdefault("protect", frozenset(["kid", "alg"]))
        headers.setdefault("include_jwk", False)
        # Imported lazily to keep the jwk -> jws dependency one-directional.
        from josepy import jws

        return jws.JWS.sign(payload=payload, key=entry.jwk, alg=alg, **headers)

    def export(self) -> "PublicJWKSet":
        """Take a public-only, point-in-time snapshot for distribution.

        Both current and retired entries are included.  Only public key
        data is copied; stored entries are left untouched, and snapshots
        returned by earlier calls are unaffected by later rotations.

        :raises josepy.errors.SerializationError: if an entry holds
            symmetric key material, which cannot be made public.
        """
        exported: List[PublicDirectoryKey] = []
        for entry in self.entries:
            if is_symmetric(entry.jwk):
                raise errors.SerializationError(
                    "Refusing to publish symmetric key {0!r}: it has no public form".format(
                        entry.kid
                    )
                )
            exported.append(
                PublicDirectoryKey(
                    kid=entry.kid,
                    jwk=entry.jwk.public_key(),
                    status=entry.status,
                )
            )
        return PublicJWKSet(tuple(exported))


@dataclass(frozen=True)
class PublicJWKSet:
    """Exported directory handed to verifiers.

    The JSON form is an RFC 7517 key set whose entries additionally carry
    ``kid`` and ``status`` members::

        {"keys": [{"kty": "RSA", "n": "...", "e": "...",
                    "kid": "...", "status": "current"}]}

    Retired entries remain present so signatures issued before a
    rotation can still be verified.
    """

    entries: Tuple[PublicDirectoryKey, ...] = ()

    def __post_init__(self) -> None:
        entries = tuple(self.entries)
        kids = [entry.kid for entry in entries]
        if len(kids) != len(set(kids)):
            raise ValueError("Duplicate kid in public directory")
        object.__setattr__(self, "entries", entries)

    def __iter__(self) -> Iterator[PublicDirectoryKey]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, kid: str) -> Optional[PublicDirectoryKey]:
        """Look up an exported entry by key id."""
        for entry in self.entries:
            if entry.kid == kid:
                return entry
        return None

    def status(self, kid: str) -> Optional[KeyStatus]:
        """Return the approval status of ``kid``, or ``None`` if absent."""
        entry = self.get(kid)
        return None if entry is None else entry.status

    def approved(self, kid: str) -> bool:
        """Whether ``kid`` is a current or retired approved key."""
        entry = self.get(kid)
        return entry is not None and entry.approved

    @property
    def current(self) -> Tuple[PublicDirectoryKey, ...]:
        """Exported entries that are current."""
        return tuple(entry for entry in self.entries if entry.status is KeyStatus.CURRENT)

    @property
    def retired(self) -> Tuple[PublicDirectoryKey, ...]:
        """Exported entries that are retired."""
        return tuple(entry for entry in self.entries if entry.status is KeyStatus.RETIRED)

    def verify(self, jws: Any, kid: Optional[str] = None) -> bool:
        """Verify every signature in ``jws`` against this snapshot.

        ``kid`` is resolved from the signature's protected or unprotected
        header unless given explicitly.  Current and retired entries are
        both accepted; a missing or unknown key id is a verification
        failure.

        :param jws: object with ``payload`` and ``signatures``.
        :param str kid: optional explicit key id for all signatures.
        """
        return all(self._verify_signature(sig, jws.payload, kid) for sig in jws.signatures)

    def _verify_signature(
        self, signature: Any, payload: bytes, kid: Optional[str]
    ) -> bool:
        resolved = signature.combined.kid if kid is None else kid
        if not resolved:
            return False
        entry = self.get(resolved)
        if entry is None:
            return False
        return signature.verify(payload, entry.jwk)

    def to_json(self) -> Dict[str, Any]:
        """Serialize the public directory as an RFC 7517 key set."""
        return {"keys": [entry.to_json() for entry in self.entries]}

    def json_dumps(self, **kwargs: Any) -> str:
        """Serialize the public directory to JSON."""
        return json.dumps(self.to_json(), **kwargs)

    @classmethod
    def from_json(cls, jobj: Mapping[str, Any]) -> "PublicJWKSet":
        """Deserialize a public directory, rejecting private material."""
        if not isinstance(jobj, ABCMapping) or "keys" not in jobj:
            raise errors.DeserializationError("Expected an object with a 'keys' member")
        keys = jobj["keys"]
        if not isinstance(keys, ABCSequence) or isinstance(keys, (str, bytes)):
            raise errors.DeserializationError("'keys' must be an array")
        return cls(tuple(PublicDirectoryKey.from_json(entry) for entry in keys))
