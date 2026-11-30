from django.core.management.base import BaseCommand, CommandError

from ...models import get_application_model
from ...settings import oauth2_settings


class Command(BaseCommand):
    help = (
        "Report or confirm token introspection eligibility (RFC 7662) for applications. "
        "Without --apply it lists the applications whose eligibility was never explicitly "
        "confirmed (introspection_grant is unset); with --apply it records a one-time "
        "decision for them. Use --client-id to confirm specific applications only."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Write the decision instead of only reporting the applications it covers.",
        )
        parser.add_argument(
            "--grant",
            action="store_true",
            help="Confirm the selected applications as allowed to introspect.",
        )
        parser.add_argument(
            "--no-grant",
            dest="grant",
            action="store_false",
            help="Confirm the selected applications as refused introspection.",
        )
        parser.set_defaults(grant=None)
        parser.add_argument(
            "--client-id",
            action="append",
            dest="client_ids",
            default=[],
            help="Only act on this client ID. Repeat for several applications.",
        )
        parser.add_argument(
            "--include-confirmed",
            action="store_true",
            help="Also select applications that already have an explicit grant.",
        )

    def handle(self, *args, **options):
        Application = get_application_model()
        grant = options["grant"]
        if options["apply"] and grant is None:
            raise CommandError("--apply needs --grant or --no-grant to decide the applications.")

        queryset = Application.objects.all()
        unconfirmed_only = not options["include_confirmed"]
        if unconfirmed_only:
            queryset = queryset.filter(introspection_grant__isnull=True)
        if options["client_ids"]:
            queryset = queryset.filter(client_id__in=options["client_ids"])
        queryset = queryset.order_by("pk")

        selected = list(queryset)
        if options["client_ids"]:
            found = {application.client_id for application in selected}
            missing = sorted(set(options["client_ids"]) - found)
            if missing:
                raise CommandError(
                    "No unconfirmed application with client ID(s): %s. Use --include-confirmed "
                    "to change an application that already has a grant." % ", ".join(missing)
                )

        if not options["apply"]:
            if not selected:
                self.stdout.write("No unconfirmed applications.")
                return
            policy = oauth2_settings.INTROSPECTION_UNCONFIRMED_POLICY
            if policy == "legacy":
                consequence = "may still introspect while INTROSPECTION_UNCONFIRMED_POLICY is 'legacy'"
            else:
                consequence = "are refused because INTROSPECTION_UNCONFIRMED_POLICY is 'explicit'"
            self.stdout.write(f"Unconfirmed applications ({consequence}):")
            for application in selected:
                self.stdout.write("  {} ({})".format(application.client_id, application.name or "unnamed"))
            return

        updated = 0
        for application in selected:
            application.set_introspection_grant(grant)
            application.save(update_fields=["introspection_grant", "can_introspect"])
            updated += 1
        decision = "allowed" if grant else "refused"
        self.stdout.write(f"Confirmed {updated} application(s) as {decision} to introspect.")
