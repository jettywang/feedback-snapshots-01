"""Server-side acceptance harness for client-assertion signing-key rotation.

The production code has no notion of an "approved retiring key": what the
authorization server trusts is exactly the key material registered for an
application when an assertion is verified. A rotation is therefore a sequence
of *material* states, and an overlap window is the period in which the old and
the new key are both present in that material:

* ``client_jwks`` (inline) changes when an operator saves the application.
* ``client_jwks_uri`` (remote) changes when the published document changes, but
  the server only observes it when its value cache expires or an unknown
  ``kid`` forces a rate-limited re-fetch. The cache timeout is therefore the
  longest the old key can outlive its publication, and the "agreed window"
  here is expressed in those terms.

Each check reports, for that individual assertion, three things together:
application identity (which application authenticated), key source (inline
material, a fresh remote read, or a cached remote set), and effective time (the
virtual clock instant), plus the local test key the server consumed. Keys are
generated per run and identified by :attr:`TestKey.local_id`, so two
applications can publish keys under the *same* JOSE ``kid`` while the report
still tells them apart.

Time is virtual: :class:`VirtualClock` replaces ``time.time`` for the duration
of a test. Both jwcrypto's ``exp``/``nbf`` checks and Django's cache expiry read
that module attribute, so advancing the clock moves assertion validity and the
remote-JWKS cache window together, without sleeping.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from django.core.cache import cache
from jwcrypto import jwk, jwt
from jwcrypto.common import JWException

from oauth2_provider.authorization_server import client_assertions
from oauth2_provider.client.client_assertions import make_client_assertion
from oauth2_provider.core.rfc7523 import JWT_BEARER_CLIENT_ASSERTION_TYPE

from ..utils import post_form


_EC_CURVE_ALGS = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}


def _alg_for(key: jwk.JWK) -> str:
    kty = key.get("kty")
    if kty == "RSA":
        return "RS256"
    if kty == "EC":
        return _EC_CURVE_ALGS[key.get("crv")]
    raise ValueError(f"no test alg for key type {kty!r}")


@dataclass(frozen=True)
class TestKey:
    """A locally generated test key with a unique, human-readable identity.

    ``local_id`` is unique across every application and checkpoint (for
    example ``app-a/retiring``), while ``kid`` is the JOSE header label the
    application publishes and the client sends. Two keys may share a ``kid``;
    ``local_id`` is what the acceptance report tracks.
    """

    local_id: str
    owner: str
    kid: str
    jwk: jwk.JWK
    alg: str


class KeyRegistry:
    """The set of local test keys, indexed by :attr:`TestKey.local_id`."""

    def __init__(self) -> None:
        self._keys: dict[str, TestKey] = {}

    def generate(
        self, local_id: str, owner: str, kid: str, *, kty: str = "EC", crv: str = "P-256"
    ) -> TestKey:
        if kty == "EC":
            key = jwk.JWK.generate(kty="EC", crv=crv, kid=kid)
        else:
            key = jwk.JWK.generate(kty="RSA", size=2048, kid=kid)
        test_key = TestKey(local_id=local_id, owner=owner, kid=kid, jwk=key, alg=_alg_for(key))
        self._keys[local_id] = test_key
        return test_key

    def get(self, local_id: str) -> TestKey:
        return self._keys[local_id]

    def all(self) -> list[TestKey]:
        return list(self._keys.values())

    def document(self, *local_ids: str) -> dict[str, Any]:
        """A JWK Set document publishing the public halves of *local_ids*."""
        return {"keys": [json.loads(self._keys[local_id].jwk.export_public()) for local_id in local_ids]}

    def ids_in_document(self, document: dict[str, Any] | None) -> set[str]:
        """Local ids whose public key appears in a JWK Set *document*."""
        if not document:
            return set()
        thumbprints = set()
        for entry in document.get("keys", []):
            if not isinstance(entry, dict):
                continue
            try:
                thumbprints.add(jwk.JWK(**entry).thumbprint())
            except (JWException, ValueError, TypeError):
                continue
        return {key.local_id for key in self._keys.values() if key.jwk.thumbprint() in thumbprints}

    def ids_verifying(self, assertion: str) -> set[str]:
        """Local ids whose key material verifies *assertion*'s signature.

        This mirrors the server's signature check only; registration,
        audience and time are asserted separately through the endpoint.
        """
        matches = set()
        for key in self._keys.values():
            token = jwt.JWT(algs=[key.alg])
            token.leeway = 3600
            try:
                token.deserialize(assertion, key.jwk)
            except (JWException, ValueError):
                continue
            matches.add(key.local_id)
        return matches


class VirtualClock:
    """A deterministic replacement for ``time.time`` driven by a test."""

    def __init__(self, monkeypatch: Any, start: float = 1800000000.0) -> None:
        self._now = float(start)
        monkeypatch.setattr(time, "time", self._time)

    def _time(self) -> float:
        return self._now

    @property
    def now(self) -> int:
        return int(self._now)

    def advance(self, seconds: float) -> int:
        self._now += seconds
        return self.now


@dataclass
class FetchEvent:
    """One in-memory read of a ``jwks_uri``."""

    uri: str
    document: dict[str, Any] | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class RemoteJwksController:
    """In-memory ``CLIENT_ASSERTION_JWKS_FETCHER`` with observable reads.

    The document served is whatever :meth:`publish` last set, so a rotation is
    expressed by republishing the set. :meth:`fail_next_reads` makes the next N
    reads raise :class:`~oauth2_provider.authorization_server.client_assertions.ClientAssertionError`,
    which is what a network or upstream failure looks like to the cache and
    forced-refetch logic. Every read is recorded in :attr:`events` so a check
    can tell whether the request fetched, used cache, or failed.
    """

    def __init__(self, uri: str) -> None:
        self.uri = uri
        self.document: dict[str, Any] = {"keys": []}
        self.events: list[FetchEvent] = []
        self._fail_remaining = 0
        self._failure_message = "in-memory jwks read failed"

    def publish(self, document: dict[str, Any]) -> None:
        self.document = document

    def fail_next_reads(self, count: int = 1, message: str | None = None) -> None:
        self._fail_remaining = count
        if message is not None:
            self._failure_message = message

    def fetch(self, uri: str) -> dict[str, Any]:
        event = FetchEvent(uri=uri)
        if self._fail_remaining > 0:
            self._fail_remaining -= 1
            event.error = self._failure_message
            self.events.append(event)
            raise client_assertions.ClientAssertionError(self._failure_message)
        event.document = json.loads(json.dumps(self.document))
        self.events.append(event)
        return json.loads(json.dumps(self.document))

    @property
    def fetcher_class(self) -> type:
        controller = self

        class _InMemoryFetcher:
            def fetch(self, uri: str) -> dict[str, Any]:
                return controller.fetch(uri)

        return _InMemoryFetcher


def _digest(uri: str) -> str:
    return hashlib.sha256(uri.encode()).hexdigest()


def cached_jwks_document(uri: str) -> dict[str, Any] | None:
    """The raw JWK Set currently in the value cache for *uri*, if any."""
    raw = cache.get(client_assertions.JWKS_CACHE_PREFIX + _digest(uri))
    return None if raw is None else json.loads(raw)


def backoff_armed(uri: str) -> bool:
    """Whether a failed read has armed the failure backoff for *uri*."""
    return bool(cache.get(client_assertions.JWKS_BACKOFF_CACHE_PREFIX + _digest(uri)))


def refetch_marker_held(uri: str) -> bool:
    """Whether the rate-limit marker for a forced refetch of *uri* is held."""
    return bool(cache.get(client_assertions.JWKS_REFETCH_CACHE_PREFIX + _digest(uri)))


@dataclass
class CheckResult:
    """One acceptance check, with identity, key source and effective time."""

    checkpoint: str
    at: int
    application_label: str
    client_id: str
    kid: str
    key_id: str
    observed_source: str
    outcome: str
    status_code: int
    accepted: bool
    consumed_key_id: str | None
    verifying_key_ids: set[str]
    note: str
    access_token: str | None = None

    def describe(self) -> str:
        return (
            f"[{self.checkpoint}] at={self.at} app={self.application_label} "
            f"({self.client_id}) kid={self.kid} key={self.key_id} "
            f"source={self.observed_source} outcome={self.outcome} "
            f"status={self.status_code} consumed={self.consumed_key_id or '-'}"
        )


class RotationReport:
    """Rows of :class:`CheckResult`, rendered as a table for the acceptance run."""

    def __init__(self) -> None:
        self.rows: list[CheckResult] = []

    def add(self, result: CheckResult) -> CheckResult:
        self.rows.append(result)
        return result

    def consumed_key_ids(self) -> list[str]:
        return [row.consumed_key_id for row in self.rows if row.consumed_key_id is not None]

    def accepted_rows(self) -> list[CheckResult]:
        return [row for row in self.rows if row.accepted]

    def table(self) -> str:
        header = (
            "checkpoint | at | application | client_id | kid | test-key | "
            "key-source | outcome | http | consumed"
        )
        lines = [header, "-" * len(header)]
        for row in self.rows:
            lines.append(
                " | ".join(
                    [
                        row.checkpoint,
                        str(row.at),
                        row.application_label,
                        row.client_id,
                        row.kid,
                        row.key_id,
                        row.observed_source,
                        row.outcome,
                        str(row.status_code),
                        row.consumed_key_id or "-",
                    ]
                )
            )
        return "\n".join(lines)


def perform_check(
    client: Any,
    *,
    report: RotationReport,
    registry: KeyRegistry,
    clock: VirtualClock,
    checkpoint: str,
    application: Any,
    application_label: str,
    key: TestKey,
    audience: str,
    controller: RemoteJwksController | None = None,
) -> CheckResult:
    """Present one assertion to the real token endpoint and record the outcome.

    The assertion is signed with *key*'s private half and names *application*'s
    ``client_id``. The result records the virtual instant, the application it
    authenticated as, the key source the server actually used (observed from
    the in-memory fetcher and the value cache), and the local key consumed.
    """
    kid = key.kid
    assertion = make_client_assertion(application.client_id, key.jwk, audience, alg=key.alg, kid=kid)

    uri = application.client_jwks_uri or None
    if uri and controller is None:
        raise AssertionError("a remote application needs its RemoteJwksController")
    events_before = len(controller.events) if uri else 0
    cache_before = cached_jwks_document(uri) if uri else None

    response = post_form(
        client,
        urlsplit(audience).path,
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": JWT_BEARER_CLIENT_ASSERTION_TYPE,
            "client_assertion": assertion,
        },
    )
    accepted = response.status_code == 200 and b"access_token" in response.content
    access_token = None
    if accepted:
        access_token = json.loads(response.content)["access_token"]

    if application.client_jwks:
        observed_source = "inline"
        effective_ids = registry.ids_in_document(json.loads(application.client_jwks))
    elif uri:
        events = controller.events[events_before:]
        successful = [event for event in events if event.ok]
        failed = [event for event in events if not event.ok]
        if successful:
            observed_source = "uri-fetch"
            effective_ids = registry.ids_in_document(successful[-1].document)
        elif failed:
            observed_source = "uri-fetch-failed"
            effective_ids = registry.ids_in_document(cache_before)
        else:
            observed_source = "uri-cache"
            effective_ids = registry.ids_in_document(cache_before)
    else:
        raise AssertionError("application registers neither client_jwks nor client_jwks_uri")

    verifying = registry.ids_verifying(assertion)
    consumed_key_id = None
    if accepted:
        matched = sorted(verifying & effective_ids)
        if len(matched) != 1:
            raise AssertionError(
                f"server accepted but {len(matched)} registered keys explain it: {matched!r}; "
                f"effective={sorted(effective_ids)} verifying={sorted(verifying)}"
            )
        consumed_key_id = matched[0]
        outcome = {
            "inline": "accepted-inline",
            "uri-fetch": "accepted-uri-fetch",
            "uri-cache": "accepted-uri-cache",
            "uri-fetch-failed": "accepted-cached-after-failed-read",
        }[observed_source]
    elif observed_source == "uri-fetch-failed" and key.local_id not in effective_ids:
        # A read was attempted and failed, and the set it fell back to cannot
        # verify the presented key. That is the operator-action state, unlike a
        # still-valid cached set or a rate-limited window that closes on its own.
        outcome = "needs-attention"
    else:
        outcome = "rejected"

    if outcome == "needs-attention":
        note = "read failed and no effective cached key matches; operator must act"
    else:
        note = {
            "accepted-inline": "inline material verified the assertion",
            "accepted-uri-fetch": "fresh remote read provided the key",
            "accepted-uri-cache": "cached remote set verified inside its window",
            "accepted-cached-after-failed-read": "read failed; cached key still verifies inside the window",
            "rejected": "presented key is not in the effective material",
        }[outcome]

    result = CheckResult(
        checkpoint=checkpoint,
        at=clock.now,
        application_label=application_label,
        client_id=application.client_id,
        kid=kid,
        key_id=key.local_id,
        observed_source=observed_source,
        outcome=outcome,
        status_code=response.status_code,
        accepted=accepted,
        consumed_key_id=consumed_key_id,
        verifying_key_ids=verifying,
        note=note,
        access_token=access_token,
    )
    return report.add(result)


def assert_check(
    result: CheckResult,
    *,
    accepted: bool,
    key_id: str | None,
    observed_source: str,
    outcome: str,
) -> None:
    """Assert one check's identity, key source, time and consumed key together."""
    assert result.accepted is accepted, result.describe()
    assert result.observed_source == observed_source, result.describe()
    assert result.outcome == outcome, result.describe()
    assert result.consumed_key_id == key_id, result.describe()
    if accepted:
        assert result.consumed_key_id == result.key_id, result.describe()
    else:
        assert result.consumed_key_id is None, result.describe()
