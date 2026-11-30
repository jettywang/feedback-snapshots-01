from io import StringIO

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password
from django.core.management import call_command
from django.core.management.base import CommandError

from oauth2_provider.authorization_server.stored_requests import REQUEST_URI_PREFIX
from oauth2_provider.models import (
    create_stored_authorization_request,
    get_application_model,
    get_stored_authorization_request_model,
)

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase


Application = get_application_model()


class CreateApplicationTest(TestCase):
    def test_command_creates_application(self):
        output = StringIO()
        self.assertEqual(Application.objects.count(), 0)
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            stdout=output,
        )
        self.assertEqual(Application.objects.count(), 1)
        self.assertIn("created successfully", output.getvalue())

    def test_missing_required_args(self):
        self.assertEqual(Application.objects.count(), 0)
        with self.assertRaises(CommandError) as ctx:
            call_command(
                "createapplication",
                "--redirect-uris=http://example.com http://example2.com",
            )

        self.assertIn("client_type", ctx.exception.args[0])
        self.assertIn("authorization_grant_type", ctx.exception.args[0])
        self.assertEqual(Application.objects.count(), 0)

    def test_command_creates_application_with_skipped_auth(self):
        self.assertEqual(Application.objects.count(), 0)
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--skip-authorization",
        )
        app = Application.objects.get()

        self.assertTrue(app.skip_authorization)

    def test_application_created_normally_with_no_skipped_auth(self):
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
        )
        app = Application.objects.get()

        self.assertFalse(app.skip_authorization)

    def test_application_created_with_can_introspect_flags(self):
        # #1451: an administrator provisioning a client decides whether it may
        # introspect tokens; without a flag the model default applies.
        for client_id, flags, expected in (
            ("default", [], True),
            ("allowed", ["--can-introspect"], True),
            ("refused", ["--no-can-introspect"], False),
        ):
            with self.subTest(flags=flags):
                call_command(
                    "createapplication",
                    "confidential",
                    "client-credentials",
                    f"--client-id={client_id}",
                    *flags,
                    stdout=StringIO(),
                )
                self.assertIs(Application.objects.get(client_id=client_id).can_introspect, expected)

    def test_application_created_with_name(self):
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--name=TEST",
        )
        app = Application.objects.get()

        self.assertEqual(app.name, "TEST")

    def test_application_created_with_client_secret(self):
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--client-secret=SECRET",
        )
        app = Application.objects.get()

        self.assertTrue(check_password("SECRET", app.client_secret))

    def test_application_created_with_client_id(self):
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--client-id=someId",
        )
        app = Application.objects.get()

        self.assertEqual(app.client_id, "someId")

    def test_application_created_with_user(self):
        User = get_user_model()
        user = User.objects.create()
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--user=%s" % user.pk,
        )
        app = Application.objects.get()

        self.assertEqual(app.user, user)

    @pytest.mark.usefixtures("oauth2_settings")
    @pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
    def test_application_created_with_algorithm(self):
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--algorithm=RS256",
        )
        app = Application.objects.get()

        self.assertEqual(app.algorithm, "RS256")

    def test_validation_failed_message(self):
        import django

        output = StringIO()
        call_command(
            "createapplication",
            "confidential",
            "authorization-code",
            "--redirect-uris=http://example.com http://example2.com",
            "--user=783",
            stdout=output,
        )

        output_str = output.getvalue()
        self.assertIn("user", output_str)
        self.assertIn("783", output_str)
        if django.VERSION < (5, 2):
            self.assertIn("does not exist", output_str)
        else:
            self.assertIn("is not a valid choice", output_str)


@pytest.mark.usefixtures("oauth2_settings")
class ClearTokensTest(TestCase):
    def test_warns_when_refresh_token_expiry_unset(self):
        # With REFRESH_TOKEN_EXPIRE_SECONDS unset, refresh tokens never age-expire and
        # cleartokens cannot reclaim expired access/ID tokens, so the command warns.
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = None
        stderr = StringIO()
        call_command("cleartokens", stderr=stderr)
        self.assertIn("REFRESH_TOKEN_EXPIRE_SECONDS is not set", stderr.getvalue())

    def test_warns_when_refresh_token_expiry_zero(self):
        # 0 is treated the same as unset (expiry disabled), so it also warns.
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = 0
        stderr = StringIO()
        call_command("cleartokens", stderr=stderr)
        self.assertIn("REFRESH_TOKEN_EXPIRE_SECONDS is not set", stderr.getvalue())

    def test_no_warning_when_refresh_token_expiry_set(self):
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = 3600
        stderr = StringIO()
        call_command("cleartokens", stderr=stderr)
        self.assertEqual(stderr.getvalue(), "")

    def test_clears_expired_stored_authorization_requests(self):
        # A stored authorization request that is never redeemed would otherwise
        # linger past its expiry; cleartokens reaps the expired rows and keeps the
        # ones still within their lifetime.
        stored_request_model = get_stored_authorization_request_model()
        create_stored_authorization_request(
            request_uri=f"{REQUEST_URI_PREFIX}expired",
            client_id="some-client",
            parameters={"client_id": "some-client"},
            expires_in=-10,
        )
        create_stored_authorization_request(
            request_uri=f"{REQUEST_URI_PREFIX}active",
            client_id="some-client",
            parameters={"client_id": "some-client"},
            expires_in=60,
        )
        call_command("cleartokens")
        remaining = list(stored_request_model.objects.values_list("request_uri", flat=True))
        self.assertEqual(remaining, [f"{REQUEST_URI_PREFIX}active"])


class IntrospectionGrantsCommandTest(TestCase):
    def _app(self, client_id, granted=None):
        application = Application.objects.create(
            name=client_id,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        )
        Application.objects.filter(pk=application.pk).update(client_id=client_id)
        application.refresh_from_db()
        if granted is not None:
            application.set_introspection_grant(granted)
            application.save()
        return application

    def test_lists_only_unconfirmed_applications(self):
        self._app("unconfirmed")
        self._app("granted", granted=True)
        self._app("refused", granted=False)
        output = StringIO()
        call_command("introspection_grants", stdout=output)
        text = output.getvalue()
        self.assertIn("unconfirmed", text)
        self.assertNotIn("granted", text)
        self.assertNotIn("refused", text)

    def test_reports_a_clean_list(self):
        self._app("granted", granted=True)
        output = StringIO()
        call_command("introspection_grants", stdout=output)
        self.assertIn("No unconfirmed applications", output.getvalue())

    def test_apply_requires_a_decision(self):
        with self.assertRaises(CommandError):
            call_command("introspection_grants", "--apply")

    def test_apply_grants_every_unconfirmed_application(self):
        first = self._app("first")
        second = self._app("second")
        refused = self._app("already-refused", granted=False)
        output = StringIO()
        call_command("introspection_grants", "--apply", "--grant", stdout=output)
        first.refresh_from_db()
        second.refresh_from_db()
        refused.refresh_from_db()
        self.assertIs(first.introspection_grant, True)
        self.assertIs(first.can_introspect, True)
        self.assertIs(second.introspection_grant, True)
        self.assertIs(refused.introspection_grant, False)
        self.assertIn("Confirmed 2 application(s) as allowed", output.getvalue())

    def test_client_id_limits_the_decision(self):
        target = self._app("target")
        untouched = self._app("untouched")
        call_command("introspection_grants", "--apply", "--no-grant", "--client-id=target", stdout=StringIO())
        target.refresh_from_db()
        untouched.refresh_from_db()
        self.assertIs(target.introspection_grant, False)
        self.assertIs(target.can_introspect, False)
        self.assertIsNone(untouched.introspection_grant)

    def test_unknown_client_id_is_an_error(self):
        with self.assertRaises(CommandError):
            call_command("introspection_grants", "--client-id=missing", stdout=StringIO())

    def test_include_confirmed_can_change_a_decision(self):
        application = self._app("decided", granted=False)
        call_command(
            "introspection_grants",
            "--apply",
            "--grant",
            "--include-confirmed",
            "--client-id=decided",
            stdout=StringIO(),
        )
        application.refresh_from_db()
        self.assertIs(application.introspection_grant, True)

    def test_apply_updates_both_fields(self):
        application = self._app("both")
        call_command("introspection_grants", "--apply", "--grant", "--client-id=both", stdout=StringIO())
        stored = Application.objects.get(pk=application.pk)
        self.assertIs(stored.introspection_grant, True)
        self.assertIs(stored.can_introspect, True)
