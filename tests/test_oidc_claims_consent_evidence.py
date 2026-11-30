"""Local, reproducible evidence for claims-parameter consent and reuse.

Runs the real authorization endpoint, consent form (posting a narrowed claims
request), code exchange, UserInfo endpoint and refresh token endpoint in-process,
and writes one JSON artifact per scenario:

* ``both-destinations.json`` -- the same named claim requested for the ID Token
  and for UserInfo, approved for both, with each destination shown separately.
* ``narrowed-userinfo-only.json`` -- the same request, but consent narrows only
  the UserInfo claim request; the ID Token keeps the full set of allowed values.
* ``legacy-authorization.json`` -- an authorization recorded before provenance was
  tracked: under the default compatibility rule it is served and labelled
  ``legacy``, but it is not fine-grained consent, so a new ``prompt=none`` request
  for that claim still needs consent; under ``require-consent`` it is withheld.

The artifacts go to ``$CLAIMS_CONSENT_EVIDENCE_DIR`` when set, otherwise to
``.claims-consent-evidence/`` at the repository root (git-ignored). Run:

    .venv/bin/python -m pytest -q -o addopts= \
        tests/test_oidc_claims_consent_evidence.py --ds=tests.settings
"""

import json
import os
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone
from jwcrypto import jwt

from oauth2_provider.models import get_access_token_model, get_grant_model
from oauth2_provider.oauth2_validators import OAuth2Validator

from . import presets
from .conftest import CLEARTEXT_SECRET
from .utils import post_form


UserModel = get_user_model()
AccessToken = get_access_token_model()
Grant = get_grant_model()

SETTINGS = deepcopy(presets.OIDC_SETTINGS_EMAIL_SCOPE)
SETTINGS["SCOPES"].update({"profile": "return profile claims"})
SETTINGS["OAUTH2_VALIDATOR_CLASS"] = type(
    "ClaimsEvidenceValidator",
    (OAuth2Validator,),
    {
        "get_additional_claims": lambda self, request: {
            "name": request.user.get_username(),
            "email": request.user.email,
        }
    },
)
SETTINGS["OIDC_CLAIMS_PARAMETER_ENABLED"] = True

STRICT_SETTINGS = deepcopy(SETTINGS)
STRICT_SETTINGS["OIDC_CLAIMS_LEGACY_CONSENT"] = "require-consent"

SAME_CLAIM_BOTH = {
    "id_token": {"email": {"values": ["test@example.com", "other@example.com"]}},
    "userinfo": {"email": {"values": ["test@example.com", "other@example.com"]}},
}


def _evidence_dir() -> Path:
    configured = os.environ.get("CLAIMS_CONSENT_EVIDENCE_DIR")
    directory = (
        Path(configured)
        if configured
        else Path(__file__).resolve().parent.parent / ".claims-consent-evidence"
    )
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _write(name: str, payload: dict) -> Path:
    path = _evidence_dir() / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return path


def _params(application, claims, scope="openid", **extra):
    params = {
        "client_id": application.client_id,
        "state": "random_state_string",
        "nonce": "random_nonce_string",
        "scope": scope,
        "redirect_uri": "http://example.org",
        "response_type": "code",
        **extra,
    }
    if claims is not None:
        params["claims"] = json.dumps(claims)
    return params


def _redirect_params(rsp):
    assert rsp.status_code == 302, rsp.content
    location = urlparse(rsp["Location"])
    return parse_qs(location.fragment or location.query)


def _authorize(client, user, application, requested, consented, **extra):
    client.force_login(user)
    query = urlencode(_params(application, requested, **extra))
    url = f"{reverse('oauth2_provider:authorize')}?{query}"
    rsp = client.get(url)
    assert rsp.status_code == 200, rsp.content
    fields = {name: value for name, value in rsp.context["form"].initial.items() if value is not None}
    if consented is not None:
        fields["claims"] = json.dumps(consented)
    rsp = client.post(url, data={**fields, "allow": True})
    return _redirect_params(rsp)


def _token(client, application, data):
    rsp = post_form(
        client,
        reverse("oauth2_provider:token"),
        data={"client_id": application.client_id, "client_secret": CLEARTEXT_SECRET, **data},
    )
    assert rsp.status_code == 200, rsp.content
    return rsp.json()


def _id_token_claims(token_data, key):
    return json.loads(jwt.JWT(key=key, jwt=token_data["id_token"]).claims)


def _userinfo(client, access_token):
    rsp = client.get(reverse("oauth2_provider:user-info"), HTTP_AUTHORIZATION=f"Bearer {access_token}")
    assert rsp.status_code == 200, rsp.content
    return rsp.json()


def _exchange(client, application, code):
    return _token(
        client,
        application,
        {"grant_type": "authorization_code", "code": code, "redirect_uri": "http://example.org"},
    )


def _token_record(access_token: str) -> dict:
    token = AccessToken.objects.get(token=access_token)
    return {
        "scope": token.scope,
        "claims": token.claims,
        "claims_source": token.claims_source,
    }


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(SETTINGS)
def test_both_destinations_same_claim_evidence(
    oauth2_settings, test_user, application, client, oidc_key
):
    params = _authorize(client, test_user, application, SAME_CLAIM_BOTH, SAME_CLAIM_BOTH)
    code = params["code"][0]
    # The code is consumed (and its grant deleted) on exchange, so record it first.
    grant = Grant.objects.get(code=code)
    grant_record = {"claims": json.loads(grant.claims), "claims_source": grant.claims_source}
    client.logout()
    token_data = _exchange(client, application, code)

    id_claims = _id_token_claims(token_data, oidc_key)
    userinfo = _userinfo(client, token_data["access_token"])
    # Record the access token before rotating: rotation deletes it.
    access_token_record = _token_record(token_data["access_token"])
    refreshed = _token(
        client,
        application,
        {"grant_type": "refresh_token", "refresh_token": token_data["refresh_token"]},
    )

    assert id_claims["email"] == test_user.email
    assert userinfo["email"] == test_user.email

    path = _write(
        "both-destinations.json",
        {
            "scenario": "same claim requested for both destinations",
            "requested_claims": SAME_CLAIM_BOTH,
            "consented_claims": SAME_CLAIM_BOTH,
            "grant": grant_record,
            "access_token": access_token_record,
            "id_token_email": id_claims.get("email"),
            "userinfo_email": userinfo.get("email"),
            "refresh": {
                "access_token": _token_record(refreshed["access_token"]),
                "id_token_email": _id_token_claims(refreshed, oidc_key).get("email"),
                "userinfo_email": _userinfo(client, refreshed["access_token"]).get("email"),
            },
        },
    )
    assert path.exists()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(SETTINGS)
def test_narrowed_one_destination_evidence(
    oauth2_settings, test_user, application, client, oidc_key
):
    consented = {
        "id_token": SAME_CLAIM_BOTH["id_token"],
        "userinfo": {"email": {"values": [test_user.email]}},
    }
    params = _authorize(client, test_user, application, SAME_CLAIM_BOTH, consented)
    code = params["code"][0]
    # The code is consumed (and its grant deleted) on exchange, so record it first.
    grant = Grant.objects.get(code=code)
    grant_record = {"claims": json.loads(grant.claims), "claims_source": grant.claims_source}
    client.logout()
    token_data = _exchange(client, application, code)

    id_claims = _id_token_claims(token_data, oidc_key)
    userinfo = _userinfo(client, token_data["access_token"])
    access_token_record = _token_record(token_data["access_token"])
    refreshed = _token(
        client,
        application,
        {"grant_type": "refresh_token", "refresh_token": token_data["refresh_token"]},
    )

    assert grant_record["claims"] == consented
    assert grant_record["claims"]["id_token"]["email"]["values"] == [
        test_user.email,
        "other@example.com",
    ]
    assert grant_record["claims"]["userinfo"]["email"]["values"] == [test_user.email]
    assert id_claims["email"] == test_user.email
    assert userinfo["email"] == test_user.email

    path = _write(
        "narrowed-userinfo-only.json",
        {
            "scenario": "same claim, consent narrows only the UserInfo claim request",
            "requested_claims": SAME_CLAIM_BOTH,
            "consented_claims": consented,
            "grant": grant_record,
            "access_token": access_token_record,
            "id_token_email": id_claims.get("email"),
            "userinfo_email": userinfo.get("email"),
            "refresh": {
                "grant_claims": grant_record["claims"],
                "access_token": _token_record(refreshed["access_token"]),
                "id_token_email": _id_token_claims(refreshed, oidc_key).get("email"),
                "userinfo_email": _userinfo(client, refreshed["access_token"]).get("email"),
            },
        },
    )
    assert path.exists()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(SETTINGS)
def test_legacy_authorization_evidence(
    oauth2_settings, test_user, application, client, oidc_key
):
    requested = {"userinfo": {"name": None}}
    params = _authorize(client, test_user, application, requested, requested)
    code = params["code"][0]
    # Simulate a grant written before claims_source existed.
    Grant.objects.filter(code=code).update(claims_source="")
    grant = Grant.objects.get(code=code)
    grant_record = {"claims": json.loads(grant.claims), "claims_source": grant.claims_source}
    client.logout()
    token_data = _exchange(client, application, code)

    userinfo = _userinfo(client, token_data["access_token"])
    assert userinfo["name"] == test_user.get_username()
    access_token_record = _token_record(token_data["access_token"])
    assert access_token_record["claims_source"] == "legacy"

    # It is not fine-grained consent: a new prompt=none request for that claim
    # is answered with consent_required rather than reusing the legacy grant.
    AccessToken.objects.create(
        user=test_user,
        application=application,
        token="legacy-prior",
        scope="openid",
        expires=timezone.now() + timedelta(hours=1),
        claims=requested,
        claims_source="",
    )
    client.force_login(test_user)
    rsp = client.get(
        reverse("oauth2_provider:authorize"),
        data=_params(application, requested, prompt="none"),
    )
    prompt_none = _redirect_params(rsp)

    path = _write(
        "legacy-authorization.json",
        {
            "scenario": "authorization recorded before provenance was tracked",
            "compatibility_rule": oauth2_settings.OIDC_CLAIMS_LEGACY_CONSENT,
            "grant": grant_record,
            "access_token": access_token_record,
            "userinfo": userinfo,
            "treated_as_fine_grained_consent": False,
            "prompt_none_reuse": prompt_none,
        },
    )
    assert prompt_none["error"] == ["consent_required"]
    assert path.exists()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(STRICT_SETTINGS)
def test_legacy_authorization_require_consent_evidence(
    oauth2_settings, test_user, application, client, oidc_key
):
    requested = {"userinfo": {"email": None}}
    params = _authorize(client, test_user, application, requested, requested)
    code = params["code"][0]
    Grant.objects.filter(code=code).update(claims_source="")
    grant = Grant.objects.get(code=code)
    grant_record = {"claims": json.loads(grant.claims), "claims_source": grant.claims_source}
    client.logout()
    token_data = _exchange(client, application, code)

    userinfo = _userinfo(client, token_data["access_token"])
    access_token_record = _token_record(token_data["access_token"])
    assert "email" not in userinfo

    refreshed = post_form(
        client,
        reverse("oauth2_provider:token"),
        data={
            "client_id": application.client_id,
            "client_secret": CLEARTEXT_SECRET,
            "grant_type": "refresh_token",
            "refresh_token": token_data["refresh_token"],
        },
    )

    path = _write(
        "legacy-authorization-require-consent.json",
        {
            "scenario": "legacy authorization under the strict compatibility rule",
            "compatibility_rule": oauth2_settings.OIDC_CLAIMS_LEGACY_CONSENT,
            "grant": grant_record,
            "access_token": access_token_record,
            "userinfo": userinfo,
            "refresh": {"status_code": refreshed.status_code, "body": refreshed.json()},
        },
    )
    assert refreshed.status_code == 400
    assert refreshed.json()["error"] == "invalid_grant"
    assert path.exists()
