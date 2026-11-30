"""Explicit introspection eligibility (RFC 7662) across default and swapped models.

The two properties are exercised separately: whether a caller *authenticates* (client
credentials or a bearer token) and whether its application is *eligible* to introspect.
An eligible client is only answered if it authenticates, and an authenticated client is
only answered if it is eligible.
"""

import datetime

import pytest
from django.contrib.auth import get_user_model
from django.core import checks
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from oauth2_provider.core.checks import validate_introspection_eligibility_configuration
from oauth2_provider.models import (
    AbstractApplication,
    get_access_token_model,
    get_application_model,
)

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .utils import get_basic_auth_header, post_form


UserModel = get_user_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"


def _application_model():
    """Resolve the model at call time, so an overridden swap is honoured."""
    return get_application_model()


def _access_token_model():
    """Resolve the token model at call time too, alongside the application model."""
    return get_access_token_model()


def _make_client(granted: bool | None, *, name: str = "client") -> AbstractApplication:
    Application = _application_model()
    application = Application.objects.create(
        name=name,
        client_type=Application.CLIENT_CONFIDENTIAL,
        authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        client_secret=CLEARTEXT_SECRET,
    )
    if granted is not None:
        application.set_introspection_grant(granted)
        application.save()
    return application


class EligibilityBehaviour:
    """Assertions shared by the default and the swapped application model."""

    def _introspect(self, application, token):
        return post_form(
            self.client,
            reverse("oauth2_provider:introspect"),
            {"token": token.token},
            **get_basic_auth_header(application.client_id, CLEARTEXT_SECRET),
        )

    @classmethod
    def setUpTestData(cls):
        cls.user = UserModel.objects.create_user("introspection_owner", "owner@example.com")
        cls.expires = timezone.now() + datetime.timedelta(days=1)

    def _token_for(self, application, token_value=None):
        return _access_token_model().objects.create(
            user=self.user,
            token=token_value or f"token-{application.pk}-{timezone.now().timestamp()}",
            application=application,
            expires=self.expires,
            scope="read",
        )

    def test_bad_credentials_are_refused_even_for_an_eligible_client(self):
        # Eligibility never substitutes for authentication: valid grant, wrong secret.
        application = _make_client(True)
        token = self._token_for(application)
        response = post_form(
            self.client,
            reverse("oauth2_provider:introspect"),
            {"token": token.token},
            **get_basic_auth_header(application.client_id, CLEARTEXT_SECRET + "-wrong"),
        )
        self.assertEqual(response.status_code, 403)

    def test_eligible_bearer_token_without_scope_is_refused(self):
        # The bearer path checks authentication (a valid token), the scope, and then
        # the client's eligibility; the scope requirement still applies.
        application = _make_client(True)
        token = _access_token_model().objects.create(
            user=self.user,
            token=f"scope-less-{application.pk}",
            application=application,
            expires=self.expires,
            scope="read",
        )
        response = post_form(
            self.client,
            reverse("oauth2_provider:introspect"),
            {"token": token.token},
            HTTP_AUTHORIZATION="Bearer " + token.token,
        )
        self.assertEqual(response.status_code, 403)

    def test_explicit_grant_allows_authenticated_client(self):
        application = _make_client(True)
        response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["active"], True)

    def test_explicit_refusal_refuses_authenticated_client(self):
        application = _make_client(False)
        response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 403)

    def test_authentication_alone_is_not_enough(self):
        # The credentials are valid; the application's grant is what refuses it.
        application = _make_client(False)
        token = self._token_for(application)
        response = self._introspect(application, token)
        self.assertEqual(response.status_code, 403)
        application.set_introspection_grant(True)
        application.save()
        response = self._introspect(application, token)
        self.assertEqual(response.status_code, 200)

    def test_legacy_policy_keeps_unconfirmed_historical_client(self):
        # No explicit grant: as before, an application opts out only explicitly.
        application = _make_client(None)
        self.assertFalse(application.introspection_is_explicitly_decided)
        response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 200)

    def test_explicit_policy_refuses_unconfirmed_historical_client(self):
        application = _make_client(None)
        with override_settings(OAUTH2_PROVIDER={"INTROSPECTION_UNCONFIRMED_POLICY": "explicit"}):
            response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 403)

    def test_explicit_policy_still_allows_confirmed_client(self):
        application = _make_client(True)
        with override_settings(OAUTH2_PROVIDER={"INTROSPECTION_UNCONFIRMED_POLICY": "explicit"}):
            response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 200)

    def test_legacy_opt_out_is_honoured_for_unconfirmed_client(self):
        application = _make_client(None)
        _application_model().objects.filter(pk=application.pk).update(can_introspect=False)
        application.refresh_from_db()
        response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 403)

    def test_explicit_grant_wins_over_legacy_opt_out(self):
        # An operator's explicit grant is authoritative, even if the mirror lags.
        application = _make_client(True)
        _application_model().objects.filter(pk=application.pk).update(can_introspect=False)
        application.refresh_from_db()
        response = self._introspect(application, self._token_for(application))
        self.assertEqual(response.status_code, 200)

    def test_bearer_path_uses_the_same_eligibility(self):
        application = _make_client(None)
        token = _access_token_model().objects.create(
            user=self.user,
            token=f"bearer-{application.pk}",
            application=application,
            expires=self.expires,
            scope="introspection",
        )
        response = post_form(
            self.client,
            reverse("oauth2_provider:introspect"),
            {"token": token.token},
            HTTP_AUTHORIZATION="Bearer " + token.token,
        )
        self.assertEqual(response.status_code, 200)

        _application_model().objects.filter(pk=application.pk).update(introspection_grant=False)
        response = post_form(
            self.client,
            reverse("oauth2_provider:introspect"),
            {"token": token.token},
            HTTP_AUTHORIZATION="Bearer " + token.token,
        )
        self.assertEqual(response.status_code, 403)


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.INTROSPECTION_SETTINGS)
class TestActiveModelEligibility(EligibilityBehaviour, TestCase):
    """Runs against whichever application model the settings module installs.

    The suite is exercised twice locally: once with ``tests.settings`` (the default
    model) and once with ``tests.settings_swapped`` (``tests.SampleApplication`` and
    ``tests.SampleAccessToken``). The token model's foreign key is bound to the
    application model at import time, so swapped models cannot be simulated inside the
    default settings module.
    """

    def test_active_model_matches_the_settings_module(self):
        from django.conf import settings

        self.assertEqual(_application_model()._meta.label, settings.OAUTH2_PROVIDER_APPLICATION_MODEL)


@pytest.mark.usefixtures("oauth2_settings")
class TestIntrospectionEligibilityCheck(TestCase):
    def _messages(self):
        return validate_introspection_eligibility_configuration(None)

    def test_legacy_policy_is_informational_only(self):
        messages = self._messages()
        self.assertEqual([message.id for message in messages], ["oauth2_provider.I002"])
        self.assertIsInstance(messages[0], checks.Info)

    def test_explicit_policy_is_clean(self):
        self.oauth2_settings.INTROSPECTION_UNCONFIRMED_POLICY = "explicit"
        self.assertEqual(self._messages(), [])

    def test_invalid_policy_is_an_error(self):
        self.oauth2_settings.INTROSPECTION_UNCONFIRMED_POLICY = "sometimes"
        messages = self._messages()
        self.assertEqual([message.id for message in messages], ["oauth2_provider.E009"])
        self.assertIsInstance(messages[0], checks.Error)


def test_model_without_a_grant_field_uses_the_legacy_policy():
    """A model that cannot carry the grant is treated as an unconfirmed client.

    This is the shape of a swapped model whose project has not migrated the new field
    yet. Under the legacy policy its older opt-out value still decides, so an upgrade
    does not break it; under the explicit policy it is refused until the field exists
    or its client ID is named in ``INTROSPECTION_ALLOWED_CLIENT_IDS``.
    """

    class HistoricalApplication:
        # ``introspection_grant`` is deliberately absent.
        client_id = "historical-without-field"
        can_introspect = True

    assert AbstractApplication.can_introspect_tokens(HistoricalApplication()) is True
    with override_settings(OAUTH2_PROVIDER={"INTROSPECTION_UNCONFIRMED_POLICY": "explicit"}):
        assert AbstractApplication.can_introspect_tokens(HistoricalApplication()) is False


@pytest.mark.usefixtures("oauth2_settings")
class TestMigrationAndAllowlist(TestCase):
    """The migration strategy for rows and models that cannot carry the grant."""

    def setUp(self):
        super().setUp()
        self.user = UserModel.objects.create_user("migration_owner", "owner@example.com")

    def _historical(self, can_introspect=True):
        """An application as it looks before the explicit grant: only the old field."""
        Application = _application_model()
        application = Application.objects.create(
            name="historical",
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
            client_secret=CLEARTEXT_SECRET,
        )
        Application.objects.filter(pk=application.pk).update(can_introspect=can_introspect)
        application.refresh_from_db()
        return application

    def test_historical_row_has_no_explicit_decision(self):
        application = self._historical()
        self.assertIsNone(application.introspection_grant)
        self.assertFalse(application.introspection_is_explicitly_decided)
        self.assertTrue(application.can_introspect_tokens())

    def test_historical_row_can_be_confirmed_in_place(self):
        application = self._historical()
        application.set_introspection_grant(False)
        application.save()
        stored = _application_model().objects.get(pk=application.pk)
        self.assertIs(stored.introspection_grant, False)
        self.assertIs(stored.can_introspect, False)
        self.assertFalse(stored.can_introspect_tokens())

    def test_allowlist_names_a_specific_historical_client(self):
        historical = self._historical()
        with override_settings(OAUTH2_PROVIDER={"INTROSPECTION_ALLOWED_CLIENT_IDS": (historical.client_id,)}):
            self.assertTrue(historical.can_introspect_tokens())

    def test_allowlist_does_not_cover_other_clients(self):
        historical = self._historical()
        with override_settings(OAUTH2_PROVIDER={"INTROSPECTION_ALLOWED_CLIENT_IDS": ("someone-else",)}):
            # The allowlist is additive; under the legacy policy the historical row
            # keeps its previous behavior regardless.
            self.assertTrue(historical.can_introspect_tokens())
        with override_settings(
            OAUTH2_PROVIDER={
                "INTROSPECTION_ALLOWED_CLIENT_IDS": ("someone-else",),
                "INTROSPECTION_UNCONFIRMED_POLICY": "explicit",
            }
        ):
            self.assertFalse(historical.can_introspect_tokens())

    def test_allowlist_works_under_the_explicit_policy(self):
        historical = self._historical()
        with override_settings(
            OAUTH2_PROVIDER={
                "INTROSPECTION_ALLOWED_CLIENT_IDS": (historical.client_id,),
                "INTROSPECTION_UNCONFIRMED_POLICY": "explicit",
            }
        ):
            self.assertTrue(historical.can_introspect_tokens())

    def test_allowlist_cannot_override_an_explicit_refusal(self):
        application = _make_client(False)
        with override_settings(
            OAUTH2_PROVIDER={"INTROSPECTION_ALLOWED_CLIENT_IDS": (application.client_id,)}
        ):
            self.assertFalse(application.can_introspect_tokens())

    def test_model_without_the_field_can_be_allowed_by_client_id(self):
        class HistoricalModel:
            client_id = "legacy-client"
            can_introspect = True

        with override_settings(
            OAUTH2_PROVIDER={
                "INTROSPECTION_ALLOWED_CLIENT_IDS": ("legacy-client",),
                "INTROSPECTION_UNCONFIRMED_POLICY": "explicit",
            }
        ):
            self.assertTrue(AbstractApplication.can_introspect_tokens(HistoricalModel()))


@pytest.mark.usefixtures("oauth2_settings")
class TestAdminGrantMirror(TestCase):
    """The admin edits the explicit grant; the legacy field is a read-only mirror."""

    def _form(self, application):
        from django.forms.models import modelform_factory

        from oauth2_provider.authorization_server.forms import ApplicationForm

        Application = _application_model()
        form_class = modelform_factory(
            Application,
            form=ApplicationForm,
            fields=("client_id", "client_type", "authorization_grant_type", "introspection_grant"),
        )
        return form_class(
            data={
                "client_id": application.client_id,
                "client_type": Application.CLIENT_CONFIDENTIAL,
                "authorization_grant_type": Application.GRANT_CLIENT_CREDENTIALS,
                "introspection_grant": "on",
            },
            instance=application,
        )

    def test_grant_form_keeps_the_legacy_mirror_in_step(self):
        application = _make_client(False)
        form = self._form(application)
        self.assertTrue(form.is_valid(), form.errors)
        saved = form.save()
        self.assertTrue(saved.introspection_grant)
        self.assertTrue(saved.can_introspect)

    def test_legacy_field_is_not_independently_editable_in_the_admin(self):
        from oauth2_provider.authorization_server.admin import ApplicationAdmin

        self.assertIn("can_introspect", ApplicationAdmin.readonly_fields)


def test_check_reports_a_swapped_model_without_the_field(monkeypatch):
    """A swapped model missing the grant gets an actionable warning, not a crash."""

    class ModelWithoutGrant:
        class _Meta:
            @staticmethod
            def get_fields():
                return [type("Field", (), {"name": "client_id"})()]

        _meta = _Meta()

    monkeypatch.setattr(
        "oauth2_provider.core.checks.get_application_model",
        lambda: ModelWithoutGrant,
        raising=False,
    )
    # The check imports the model lazily from its own module.
    import oauth2_provider.models as models_module

    monkeypatch.setattr(models_module, "get_application_model", lambda: ModelWithoutGrant)
    messages = validate_introspection_eligibility_configuration(None)
    assert [message.id for message in messages] == ["oauth2_provider.W014"]
    assert isinstance(messages[0], checks.Warning)
