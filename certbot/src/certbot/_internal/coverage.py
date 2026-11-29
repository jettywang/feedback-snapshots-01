"""Preview and gate domain-coverage changes across renewable certificate lineages.

When several certificates on a machine cover an overlapping set of sites, dropping a
domain from one lineage during a renewal can leave a site without any certificate.
This module keeps the three pieces of evidence involved in such a decision separate:

* the *candidate* change (the lineage being renewed and its proposed set of names),
* the *other* certificates already in use (everything except the candidate lineage), and
* the *maintained scope* (the union of sites the operator still expects to be covered).

A change is only applied when every removed domain is either explicitly approved by the
operator or still covered by another in-use certificate. When the available evidence is
incomplete (for example a renewal configuration file cannot be parsed), the change is not
guessed to be safe; instead a checkable plan is produced describing the sites that still
need maintenance.
"""
import datetime
import json
import logging
from typing import Optional

from certbot import configuration
from certbot import errors
from certbot._internal import san
from certbot._internal import storage
from certbot.compat import os
from certbot.display import util as display_util

logger = logging.getLogger(__name__)


class DomainChange:
    """A proposed change to the names covered by a single certificate lineage.

    :ivar str certname: name of the lineage being changed.
    :ivar set[str] current_names: names currently covered by the lineage.
    :ivar set[str] proposed_names: names the lineage would cover after the change.
    :ivar set[str] approved_removals: domain removals the operator explicitly approved.
    """

    def __init__(self, certname: str, current_names: set[str], proposed_names: set[str],
                 approved_removals: Optional[set[str]] = None) -> None:
        self.certname = certname
        self.current_names = set(current_names)
        self.proposed_names = set(proposed_names)
        self.approved_removals = set(approved_removals or set())

    @property
    def added(self) -> set[str]:
        """Names introduced by the change."""
        return self.proposed_names - self.current_names

    @property
    def removed(self) -> set[str]:
        """Names the change would stop covering on this lineage."""
        return self.current_names - self.proposed_names

    @property
    def unapproved_removals(self) -> set[str]:
        """Removed names that the operator has not explicitly approved."""
        return self.removed - self.approved_removals

    def is_approved(self, name: str) -> bool:
        """Return whether removal of ``name`` was explicitly approved."""
        return name in self.approved_removals

    def to_dict(self) -> dict:
        """Serialize the change to a plain, JSON-friendly dictionary."""
        return {
            "certname": self.certname,
            "current_names": sorted(self.current_names),
            "proposed_names": sorted(self.proposed_names),
            "approved_removals": sorted(self.approved_removals),
            "added": sorted(self.added),
            "removed": sorted(self.removed),
        }


class CoverageInventory:
    """The certificates currently in use, excluding the candidate lineage.

    ``lineages`` holds successfully parsed renewable certificates; ``unparsable`` holds
    the renewal configuration files that could not be read, so that missing evidence is
    never silently ignored.
    """

    def __init__(self, lineages: list[storage.RenewableCert],
                 unparsable: Optional[list[str]] = None) -> None:
        self.lineages = list(lineages)
        self.unparsable = list(unparsable or [])

    @classmethod
    def from_config(cls, config: configuration.NamespaceConfig,
                    candidate_certname: str) -> "CoverageInventory":
        """Build an inventory of every in-use lineage other than the candidate.

        Renewal configuration files that cannot be parsed are recorded rather than
        raised, because their coverage is evidence we do not have.
        """
        lineages: list[storage.RenewableCert] = []
        unparsable: list[str] = []
        for renewal_file in storage.renewal_conf_files(config):
            lineagename = storage.lineagename_for_filename(renewal_file)
            if lineagename == candidate_certname:
                continue
            try:
                lineages.append(storage.RenewableCert(renewal_file, config))
            except (OSError, errors.CertStorageError) as error:
                logger.warning("Could not read %s while checking coverage: %s",
                               renewal_file, error)
                unparsable.append(renewal_file)
        return cls(lineages, unparsable)

    @property
    def evidence_complete(self) -> bool:
        """Whether every renewal configuration file could be examined."""
        return not self.unparsable

    def names_by_lineage(self) -> dict[str, set[str]]:
        """Map each in-use lineage name to the names it currently covers."""
        coverage: dict[str, set[str]] = {}
        for lineage in self.lineages:
            coverage[lineage.lineagename] = set(map(str, lineage.sans()))
        return coverage

    def covered_names(self) -> set[str]:
        """Return the union of names covered by every in-use lineage."""
        covered: set[str] = set()
        for names in self.names_by_lineage().values():
            covered |= names
        return covered

    def lineages_covering(self, name: str) -> list[str]:
        """Return the names of in-use lineages that currently cover ``name``."""
        return sorted(certname for certname, names in self.names_by_lineage().items()
                      if name in names)


class CoveragePlan:
    """A checkable description of the projected coverage after a candidate change.

    The plan separates names that remain covered from sites that would lose coverage and
    from the evidence that could not be gathered. It is intentionally serializable so it
    can be reviewed later when the operator cannot decide immediately.
    """

    def __init__(self, change: DomainChange, inventory: CoverageInventory,
                 maintained_scope: set[str]) -> None:
        self.change = change
        self.inventory = inventory
        self.maintained_scope = set(maintained_scope)
        self.other_coverage = inventory.names_by_lineage()

        other_covered = inventory.covered_names()
        # A removed name is safe without a prompt when another in-use cert still covers it.
        self.backfilled = change.removed & other_covered
        self.unsupported_removals = change.unapproved_removals - other_covered
        self.approved_removals = change.removed - self.unsupported_removals - self.backfilled

        # Projected coverage is the candidate's new names plus everything still in use.
        self.projected_coverage = change.proposed_names | other_covered
        # Sites the operator still expects that no certificate would cover afterwards.
        self.coverage_gaps = self.maintained_scope - self.projected_coverage

    @property
    def evidence_complete(self) -> bool:
        """Whether every renewal configuration file could be examined."""
        return not self.inventory.unparsable

    @property
    def is_safe(self) -> bool:
        """Whether the change can be applied without an unapproved, uncovered removal."""
        return not self.coverage_gaps and not self.unsupported_removals and \
            self.evidence_complete

    def sites_still_needing_maintenance(self) -> set[str]:
        """Sites that must still be covered once the change is applied."""
        return set(self.coverage_gaps) | set(self.unsupported_removals)

    def to_dict(self) -> dict:
        """Serialize the plan to a plain, JSON-friendly dictionary."""
        return {
            "generated_at": datetime.datetime.now(datetime.timezone.utc)
                .isoformat(timespec="seconds"),
            "candidate": self.change.to_dict(),
            "other_certificates": {
                name: sorted(names) for name, names in sorted(self.other_coverage.items())
            },
            "maintained_scope": sorted(self.maintained_scope),
            "backfilled_removals": sorted(self.backfilled),
            "approved_removals": sorted(self.approved_removals),
            "unsupported_removals": sorted(self.unsupported_removals),
            "projected_coverage": sorted(self.projected_coverage),
            "coverage_gaps": sorted(self.coverage_gaps),
            "unparsable_renewal_files": list(self.inventory.unparsable),
            "evidence_complete": self.evidence_complete,
            "is_safe": self.is_safe,
            "sites_still_needing_maintenance":
                sorted(self.sites_still_needing_maintenance()),
        }

    def write_json(self, path: str) -> None:
        """Persist the plan as JSON so the decision can be reviewed later."""
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
            handle.write("\n")

    def render(self) -> str:
        """Return a human-readable summary of the projected coverage."""
        lines = [
            f"Coverage change preview for certificate '{self.change.certname}':",
            f"  keeping: {san.display(san.guess(sorted(self.change.proposed_names)))}",
        ]
        if self.change.added:
            lines.append("  adding: " + ", ".join(sorted(self.change.added)))
        if self.change.removed:
            lines.append("  removing: " + ", ".join(sorted(self.change.removed)))
        if self.backfilled:
            lines.append("  still covered by other certificates: "
                         + ", ".join(sorted(self.backfilled)))
        if self.unsupported_removals:
            lines.append("  NOT approved and not covered elsewhere: "
                         + ", ".join(sorted(self.unsupported_removals)))
        if self.coverage_gaps:
            lines.append("  sites that would lose all coverage: "
                         + ", ".join(sorted(self.coverage_gaps)))
        if self.inventory.unparsable:
            lines.append("  evidence missing; could not read: "
                         + ", ".join(self.inventory.unparsable))
        verdict = "safe to apply" if self.is_safe else \
            "blocked; review sites still needing maintenance"
        lines.append(f"  verdict: {verdict}")
        return "\n".join(lines)

    def notify(self) -> None:
        """Print the preview summary to the Certbot display."""
        for line in self.render().splitlines():
            display_util.notify(line)


def evaluate_change(change: DomainChange, inventory: CoverageInventory,
                    maintained_scope: set[str]) -> CoveragePlan:
    """Evaluate a candidate change against the other certificates and maintained scope.

    The three inputs are kept distinct so that callers can reason separately about the
    candidate, the certificates already in use, and the sites the operator expects to keep.
    """
    return CoveragePlan(change, inventory, maintained_scope)


def require_approved_change(plan: CoveragePlan) -> None:
    """Raise if the plan cannot be applied without losing required coverage.

    :raises errors.CoverageError: when an unapproved removal or an evidence gap would
        leave a maintained site without coverage.
    """
    if plan.is_safe:
        return
    missing = plan.sites_still_needing_maintenance()
    details = ", ".join(sorted(missing)) if missing else \
        "renewal configuration files that could not be read"
    raise errors.CoverageError(
        f"Refusing to change certificate '{plan.change.certname}': the following sites "
        f"would lose coverage and the removal was not explicitly approved: {details}. "
        "Approve the removal or keep the domain on the certificate.")
