"""The schema step behind explicit introspection eligibility.

The migration only adds a nullable column, so it must leave every historical row
unconfirmed (``introspection_grant`` NULL) and its old ``can_introspect`` value untouched.
The legacy policy can then keep the row working, and an operator can confirm it later.
"""

import unittest

from django.conf import settings
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase


APP_LABEL = "oauth2_provider"
BEFORE = (APP_LABEL, "0032_accesstoken_claims")
TARGET = (APP_LABEL, "0033_application_introspection_grant")


@unittest.skipUnless(
    getattr(settings, "OAUTH2_PROVIDER_APPLICATION_MODEL", "oauth2_provider.Application")
    == "oauth2_provider.Application",
    "The oauth2_provider Application is swapped out; its project migrates its own model.",
)
class TestMigration0033IntrospectionGrant(TransactionTestCase):
    databases = {"default"}

    def setUp(self):
        super().setUp()
        executor = MigrationExecutor(connection)
        executor.migrate([BEFORE])
        executor.loader.build_graph()
        self.executor = executor

    def tearDown(self):
        executor = MigrationExecutor(connection)
        executor.loader.build_graph()
        executor.migrate(executor.loader.graph.leaf_nodes())
        super().tearDown()

    def test_historical_rows_stay_unconfirmed(self):
        state = self.executor.loader.project_state(BEFORE)
        HistoricalApplication = state.apps.get_model(APP_LABEL, "Application")
        application = HistoricalApplication.objects.create(
            name="pre-grant",
            client_type="confidential",
            authorization_grant_type="client-credentials",
            can_introspect=True,
        )

        executor = MigrationExecutor(connection)
        executor.migrate([TARGET])
        executor.loader.build_graph()
        NewApplication = executor.loader.project_state(TARGET).apps.get_model(APP_LABEL, "Application")

        stored = NewApplication.objects.get(pk=application.pk)
        # The new field has no decision; the historical opt-out value is preserved so
        # the legacy policy can act on it.
        assert stored.introspection_grant is None
        assert stored.can_introspect is True

    def test_migration_is_reversible(self):
        executor = MigrationExecutor(connection)
        executor.migrate([TARGET])
        executor.loader.build_graph()
        executor.migrate([BEFORE])
        executor.loader.build_graph()

        state = executor.loader.project_state(BEFORE)
        field_names = {
            field.name for field in state.apps.get_model(APP_LABEL, "Application")._meta.get_fields()
        }
        assert "introspection_grant" not in field_names
        assert "can_introspect" in field_names
