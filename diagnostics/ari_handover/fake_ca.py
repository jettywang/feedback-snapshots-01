"""A tiny, deterministic stand-in for an ACME directory + RenewalInfo endpoint."""
from __future__ import annotations

import dataclasses
import datetime
from acme import messages


@dataclasses.dataclass(frozen=True)
class Suggestion:
    """One CA-side ARI answer, keyed to a specific certificate identity."""

    cert_key: str
    start: datetime.datetime
    end: datetime.datetime
    lineage_name: str
    note: str = ""

    def window(self) -> messages.RenewalInfo:
        return messages.RenewalInfo.from_json({
            "suggestedWindow": {
                "start": self.start.isoformat().replace("+00:00", "Z"),
                "end": self.end.isoformat().replace("+00:00", "Z"),
            },
            "explanationURL": "https://fake-ca.invalid/ari/" + self.cert_key,
        })


@dataclasses.dataclass(frozen=True)
class FakeResponse:
    """The small slice of ``requests.Response`` used by ``ClientV2``."""

    payload: dict
    headers: dict
    status_code: int = 200

    def json(self) -> dict:
        return self.payload


class FakeCA:
    """A fake CA with per-certificate ARI entries and request accounting.

    The directory advertises a ``renewalInfo`` base URL. Requests are answered
    only for certificate keys explicitly registered through :meth:`suggest`.
    Any other key gets a controlled 404-shaped error, which lets the diagnostic
    prove which certificate identity Certbot actually asked about.
    """

    def __init__(self, base_url: str = "https://fake-ca.invalid/acme",
                 retry_after_seconds: int = 30) -> None:
        self.base_url = base_url.rstrip("/")
        self.retry_after_seconds = retry_after_seconds
        self.ari_enabled = True
        self._suggestions: dict[str, Suggestion] = {}
        self.requests: list[str] = []
        self.served: list[tuple[str, Suggestion]] = []

    @property
    def directory(self) -> messages.Directory:
        fields = {
            "newNonce": self.base_url + "/new-nonce",
            "newAccount": self.base_url + "/new-account",
            "newOrder": self.base_url + "/new-order",
            "revokeCert": self.base_url + "/revoke-cert",
        }
        if self.ari_enabled:
            fields["renewalInfo"] = self.base_url + "/renewal-info"
        return messages.Directory(fields)

    def suggest(self, suggestion: Suggestion) -> None:
        self._suggestions[suggestion.cert_key] = suggestion

    def get(self, url: str, **_kwargs) -> FakeResponse:
        self.requests.append(url)
        prefix = self.base_url + "/renewal-info/"
        if not url.startswith(prefix):
            raise AssertionError(f"unexpected fake-CA GET {url!r}")
        cert_key = url[len(prefix):]
        suggestion = self._suggestions.get(cert_key)
        if suggestion is None:
            raise LookupError(
                f"fake CA has no ARI suggestion for certificate key {cert_key!r}")
        self.served.append((cert_key, suggestion))
        return FakeResponse(
            payload=suggestion.window().to_json(),
            headers={"Retry-After": str(self.retry_after_seconds)},
        )
