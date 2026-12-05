"""Contract tests for application-scoped account binding with PyJWT.

The two synthetic applications below share one local PyJWT signing key, as
applications that reuse the same account service often do. Each application
owns a separate synthetic account directory. Two accounts in different
applications deliberately use the same short display number (``1001``), so a
verified signature and a verified ``sub`` string are not enough to decide which
application a resource belongs to.

The contract exercised here is that the only allowed business entry point
validates the token against the *actual audience* of the application it serves,
and then uses the verified ``sub`` value to query that application's own
directory. A credential minted for one application must not be able to read the
same-numbered account in the other application.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

import pytest

import jwt
from jwt.exceptions import (
    InvalidAudienceError,
    InvalidSubjectError,
    MissingRequiredClaimError,
)

# One key is shared by both applications. It is long enough for HS256 so the
# tests exercise the binding contract rather than key-length warnings.
SHARED_KEY = b"synthetic-shared-local-signing-key-0123456789"

ALPHA_AUDIENCE = "urn:synthetic:app:alpha"
BETA_AUDIENCE = "urn:synthetic:app:beta"

ALPHA_DIRECTORY_NAME = "synthetic-alpha-accounts"
BETA_DIRECTORY_NAME = "synthetic-beta-accounts"

COLLIDING_ACCOUNT_NUMBER = "1001"


@dataclass(frozen=True)
class AccountProfile:
    account_number: str
    display_name: str
    entitlement: str


# Two maintained synthetic directories. Both contain ``1001``, but the records
# describe different accounts belonging to different applications.
ALPHA_ACCOUNTS: Mapping[str, AccountProfile] = {
    COLLIDING_ACCOUNT_NUMBER: AccountProfile(
        account_number=COLLIDING_ACCOUNT_NUMBER,
        display_name="Alpha test account 1001",
        entitlement="alpha:reports:1001",
    ),
    "2002": AccountProfile(
        account_number="2002",
        display_name="Alpha test account 2002",
        entitlement="alpha:reports:2002",
    ),
}

BETA_ACCOUNTS: Mapping[str, AccountProfile] = {
    COLLIDING_ACCOUNT_NUMBER: AccountProfile(
        account_number=COLLIDING_ACCOUNT_NUMBER,
        display_name="Beta test account 1001",
        entitlement="beta:invoices:1001",
    ),
    "3003": AccountProfile(
        account_number="3003",
        display_name="Beta test account 3003",
        entitlement="beta:invoices:3003",
    ),
}


class SyntheticAccountDirectory:
    """A local account directory that records every lookup it receives."""

    def __init__(self, name: str, accounts: Mapping[str, AccountProfile]) -> None:
        self.name = name
        self._accounts = dict(accounts)
        self.lookups: list[str] = []

    def lookup(self, account_number: str) -> AccountProfile | None:
        self.lookups.append(account_number)
        return self._accounts.get(account_number)

    def contains(self, account_number: str) -> bool:
        return account_number in self._accounts


@dataclass(frozen=True)
class ApplicationBinding:
    application: str
    audience: str
    directory: SyntheticAccountDirectory


@dataclass(frozen=True)
class AuthorizedAccess:
    """The observable result of the allowed business entry point."""

    application: str
    verified_subject: str
    directory_queried: str
    authorized_resource: str | None


def issue_local_credential(*, audience: str, subject: str | int) -> str:
    return jwt.encode(
        {"aud": audience, "sub": subject},
        SHARED_KEY,
        algorithm="HS256",
    )


def authorize_application_access(
    token: str,
    *,
    app: ApplicationBinding,
) -> AuthorizedAccess:
    """The only allowed business entry point for an application token.

    The token is validated against this application's actual audience. Only
    after that succeeds is the verified ``sub`` used to query this application's
    own local directory. A token for another application fails audience
    validation before any directory is read.
    """
    payload = jwt.decode(
        token,
        SHARED_KEY,
        algorithms=["HS256"],
        audience=app.audience,
        options={"require": ["aud", "sub"]},
    )

    subject = payload["sub"]
    if not isinstance(subject, str):
        raise InvalidSubjectError("Subject must be a string")

    profile = app.directory.lookup(subject)
    return AuthorizedAccess(
        application=app.application,
        verified_subject=subject,
        directory_queried=app.directory.name,
        authorized_resource=None if profile is None else profile.entitlement,
    )


@pytest.fixture
def alpha_directory() -> SyntheticAccountDirectory:
    return SyntheticAccountDirectory(ALPHA_DIRECTORY_NAME, ALPHA_ACCOUNTS)


@pytest.fixture
def beta_directory() -> SyntheticAccountDirectory:
    return SyntheticAccountDirectory(BETA_DIRECTORY_NAME, BETA_ACCOUNTS)


@pytest.fixture
def alpha_app(alpha_directory: SyntheticAccountDirectory) -> ApplicationBinding:
    return ApplicationBinding("alpha", ALPHA_AUDIENCE, alpha_directory)


@pytest.fixture
def beta_app(beta_directory: SyntheticAccountDirectory) -> ApplicationBinding:
    return ApplicationBinding("beta", BETA_AUDIENCE, beta_directory)


def test_signature_verification_alone_cannot_separate_same_numbered_accounts(
    alpha_app: ApplicationBinding, beta_app: ApplicationBinding
) -> None:
    # Both tokens are signed with the same key, both decode, and both carry the
    # same short subject string. Audience is the only claim that tells the two
    # resources apart, which is why the business entry point must verify it.
    alpha_token = issue_local_credential(
        audience=alpha_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )
    beta_token = issue_local_credential(
        audience=beta_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )

    alpha_payload = jwt.decode(
        alpha_token, SHARED_KEY, algorithms=["HS256"], options={"verify_aud": False}
    )
    beta_payload = jwt.decode(
        beta_token, SHARED_KEY, algorithms=["HS256"], options={"verify_aud": False}
    )

    assert alpha_payload["sub"] == beta_payload["sub"] == COLLIDING_ACCOUNT_NUMBER
    assert alpha_payload["aud"] == ALPHA_AUDIENCE
    assert beta_payload["aud"] == BETA_AUDIENCE


def test_matching_application_reads_only_its_own_directory(
    alpha_app: ApplicationBinding, beta_app: ApplicationBinding
) -> None:
    alpha_token = issue_local_credential(
        audience=alpha_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )
    beta_token = issue_local_credential(
        audience=beta_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )

    alpha_access = authorize_application_access(alpha_token, app=alpha_app)
    beta_access = authorize_application_access(beta_token, app=beta_app)

    assert alpha_access == AuthorizedAccess(
        application="alpha",
        verified_subject=COLLIDING_ACCOUNT_NUMBER,
        directory_queried=ALPHA_DIRECTORY_NAME,
        authorized_resource="alpha:reports:1001",
    )
    assert beta_access == AuthorizedAccess(
        application="beta",
        verified_subject=COLLIDING_ACCOUNT_NUMBER,
        directory_queried=BETA_DIRECTORY_NAME,
        authorized_resource="beta:invoices:1001",
    )

    # The same short number resolved to different resources because each entry
    # queried its own directory, and only its own directory.
    assert alpha_app.directory.lookups == [COLLIDING_ACCOUNT_NUMBER]
    assert beta_app.directory.lookups == [COLLIDING_ACCOUNT_NUMBER]
    assert alpha_access.authorized_resource != beta_access.authorized_resource


def test_cross_application_credentials_are_rejected_without_any_directory_read(
    alpha_app: ApplicationBinding, beta_app: ApplicationBinding
) -> None:
    alpha_token = issue_local_credential(
        audience=alpha_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )
    beta_token = issue_local_credential(
        audience=beta_app.audience, subject=COLLIDING_ACCOUNT_NUMBER
    )

    cross_attempts = [
        (alpha_token, beta_app),
        (beta_token, alpha_app),
    ]

    outcomes: list[tuple[str, list[str]]] = []
    for token, target_app in cross_attempts:
        # The signature is valid for the shared key, so rejection must come
        # from the actual audience check, not from signature verification.
        signature_only = jwt.decode(
            token, SHARED_KEY, algorithms=["HS256"], options={"verify_aud": False}
        )
        assert signature_only["sub"] == COLLIDING_ACCOUNT_NUMBER

        with pytest.raises(InvalidAudienceError):
            authorize_application_access(token, app=target_app)

        outcomes.append((target_app.application, target_app.directory.lookups.copy()))

    assert outcomes == [("beta", []), ("alpha", [])]
    assert alpha_app.directory.lookups == []
    assert beta_app.directory.lookups == []

    # The rejection is not an accident of a missing record: the other
    # application's directory really does contain the same number, yet the
    # mismatched credential never reached it.
    assert beta_app.directory.contains(COLLIDING_ACCOUNT_NUMBER)
    assert alpha_app.directory.contains(COLLIDING_ACCOUNT_NUMBER)


def test_non_string_subject_is_rejected_before_directory_lookup(
    alpha_app: ApplicationBinding,
) -> None:
    numeric_token = issue_local_credential(
        audience=alpha_app.audience, subject=int(COLLIDING_ACCOUNT_NUMBER)
    )

    # The directory has an entry for the textual number, so a coercing lookup
    # would find an account. PyJWT's subject-is-a-string contract must prevent
    # the lookup from happening at all.
    assert alpha_app.directory.contains(COLLIDING_ACCOUNT_NUMBER)

    with pytest.raises(InvalidSubjectError):
        authorize_application_access(numeric_token, app=alpha_app)

    assert alpha_app.directory.lookups == []


def test_tokens_without_audience_or_subject_do_not_reach_a_directory(
    alpha_app: ApplicationBinding,
) -> None:
    token_without_audience = jwt.encode(
        {"sub": COLLIDING_ACCOUNT_NUMBER}, SHARED_KEY, algorithm="HS256"
    )
    token_without_subject = jwt.encode(
        {"aud": ALPHA_AUDIENCE}, SHARED_KEY, algorithm="HS256"
    )

    with pytest.raises(MissingRequiredClaimError, match="aud"):
        authorize_application_access(token_without_audience, app=alpha_app)

    with pytest.raises(MissingRequiredClaimError, match="sub"):
        authorize_application_access(token_without_subject, app=alpha_app)

    assert alpha_app.directory.lookups == []


def test_ordinary_authorized_access_is_preserved(
    alpha_app: ApplicationBinding, beta_app: ApplicationBinding
) -> None:
    # Account numbers that do not collide keep their previous behavior in both
    # applications: a normal local credential still reaches the matching
    # directory and reads its own resource.
    ordinary_alpha = issue_local_credential(audience=alpha_app.audience, subject="2002")
    ordinary_beta = issue_local_credential(audience=beta_app.audience, subject="3003")

    alpha_access = authorize_application_access(ordinary_alpha, app=alpha_app)
    beta_access = authorize_application_access(ordinary_beta, app=beta_app)

    assert alpha_access.authorized_resource == "alpha:reports:2002"
    assert beta_access.authorized_resource == "beta:invoices:3003"
    assert alpha_app.directory.lookups == ["2002"]
    assert beta_app.directory.lookups == ["3003"]
