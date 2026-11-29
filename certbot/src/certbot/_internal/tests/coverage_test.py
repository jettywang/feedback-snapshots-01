"""Tests for certbot._internal.coverage"""
import datetime
import json
import sys
from unittest import mock

import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509

from certbot import errors
from certbot._internal import coverage
from certbot._internal import storage
from certbot.compat import os
import certbot.tests.util as test_util


def generate_test_cert(domains: list[str]) -> tuple[bytes, bytes, bytes]:
    """Generate a self-signed EC certificate and return cert, privkey and chain PEMs."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domains[0])])
    not_before = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in domains]),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    # A self-signed test certificate has no separate issuer chain.
    chain_pem = b""
    return cert_pem, key_pem, chain_pem


class CoverageTestCase(test_util.ConfigTestCase):
    """Base test case that builds two partially overlapping renewable lineages."""

    # Cert A covers alpha, beta and gamma; cert B overlaps on beta and also covers delta.
    CERT_A_DOMAINS = ["alpha.example", "beta.example", "gamma.example"]
    CERT_B_DOMAINS = ["beta.example", "delta.example"]

    def setUp(self) -> None:
        super().setUp()
        self.lineages: dict[str, storage.RenewableCert] = {}
        # new_lineage persists renewal params through relevant_values; stub it out so the
        # self-contained NamespaceConfig does not need a fully populated CLI parser.
        with mock.patch("certbot._internal.storage.relevant_values") as mock_rv:
            mock_rv.side_effect = lambda config: config.to_dict()
            self.lineages["cert-a"] = self._new_lineage("cert-a", self.CERT_A_DOMAINS)
            self.lineages["cert-b"] = self._new_lineage("cert-b", self.CERT_B_DOMAINS)

    def _new_lineage(self, name: str, domains: list[str]) -> storage.RenewableCert:
        cert_pem, key_pem, chain_pem = generate_test_cert(domains)
        return storage.RenewableCert.new_lineage(
            name, cert_pem, key_pem, chain_pem, self.config)

    def _inventory(self, candidate: str) -> coverage.CoverageInventory:
        return coverage.CoverageInventory.from_config(self.config, candidate)


class DomainChangeTest(CoverageTestCase):
    def test_added_removed_and_approval_classification(self):
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            # gamma is dropped and alpha kept; nothing is added.
            proposed_names={"alpha.example", "beta.example"},
            approved_removals={"gamma.example"},
        )
        assert change.added == set()
        assert change.removed == {"gamma.example"}
        assert change.unapproved_removals == set()
        assert change.is_approved("gamma.example")
        assert not change.is_approved("alpha.example")

    def test_unapproved_removal_is_detected(self):
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "beta.example"},
        )
        assert change.removed == {"gamma.example"}
        assert change.unapproved_removals == {"gamma.example"}


class CoverageInventoryTest(CoverageTestCase):
    def test_inventory_excludes_candidate_and_maps_overlap(self):
        inventory = self._inventory("cert-a")
        assert [lineage.lineagename for lineage in inventory.lineages] == ["cert-b"]
        assert inventory.covered_names() == set(self.CERT_B_DOMAINS)
        assert inventory.lineages_covering("beta.example") == ["cert-b"]
        assert inventory.lineages_covering("gamma.example") == []
        assert inventory.unparsable == []
        assert inventory.evidence_complete is True

    def test_unparsable_renewal_file_is_recorded_as_missing_evidence(self):
        # Corrupt cert-b's renewal configuration so its coverage cannot be read.
        conf_b = storage.renewal_file_for_certname(self.config, "cert-b")
        with open(conf_b, "w") as handle:
            handle.write("[unclosed section")
        inventory = self._inventory("cert-a")
        assert inventory.unparsable == [conf_b]
        # The broken lineage contributes no coverage, but its absence is not hidden.
        assert "cert-b" not in inventory.names_by_lineage()


class EvaluateChangeTest(CoverageTestCase):
    def _maintained_scope(self) -> set[str]:
        return set(self.CERT_A_DOMAINS) | set(self.CERT_B_DOMAINS)

    def test_overlapping_domain_is_backfilled_without_approval(self):
        # Dropping beta from cert-a is safe even without approval because cert-b keeps it.
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "gamma.example"},
        )
        plan = coverage.evaluate_change(change, self._inventory("cert-a"),
                                        self._maintained_scope())
        assert plan.backfilled == {"beta.example"}
        assert plan.unsupported_removals == set()
        assert plan.coverage_gaps == set()
        assert plan.is_safe
        coverage.require_approved_change(plan)  # must not raise

    def test_reject_change_that_drops_uncovered_domain(self):
        # gamma exists only on cert-a; dropping it leaves a maintained site uncovered.
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "beta.example"},
        )
        plan = coverage.evaluate_change(change, self._inventory("cert-a"),
                                        self._maintained_scope())
        assert plan.unsupported_removals == {"gamma.example"}
        assert plan.coverage_gaps == {"gamma.example"}
        assert not plan.is_safe
        assert plan.sites_still_needing_maintenance() == {"gamma.example"}
        with pytest.raises(errors.CoverageError, match="gamma.example"):
            coverage.require_approved_change(plan)

    def test_approve_change_makes_otherwise_unsafe_plan_safe(self):
        # Explicitly approving the gamma removal is enough to proceed; the maintained
        # scope is narrowed to what the operator still expects to be covered.
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "beta.example"},
            approved_removals={"gamma.example"},
        )
        maintained = {"alpha.example", "beta.example", "delta.example"}
        plan = coverage.evaluate_change(change, self._inventory("cert-a"), maintained)
        assert plan.approved_removals == {"gamma.example"}
        assert plan.coverage_gaps == set()
        assert plan.is_safe
        coverage.require_approved_change(plan)  # must not raise

    def test_incomplete_evidence_keeps_a_checkable_plan(self):
        conf_b = storage.renewal_file_for_certname(self.config, "cert-b")
        with open(conf_b, "w") as handle:
            handle.write("[unclosed section")
        # beta looks safe to drop only because cert-b cannot be read. The missing
        # evidence must keep the plan blocked and the site listed for maintenance.
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "gamma.example"},
        )
        plan = coverage.evaluate_change(change, self._inventory("cert-a"),
                                        self._maintained_scope())
        assert not plan.evidence_complete
        assert plan.inventory.unparsable == [conf_b]
        assert not plan.is_safe
        assert "beta.example" in plan.sites_still_needing_maintenance()
        with pytest.raises(errors.CoverageError):
            coverage.require_approved_change(plan)


class PlanPersistenceAndRenderingTest(CoverageTestCase):
    def test_plan_is_serialized_to_json(self):
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "beta.example"},
        )
        plan = coverage.evaluate_change(
            change, self._inventory("cert-a"),
            set(self.CERT_A_DOMAINS) | set(self.CERT_B_DOMAINS))
        output = os.path.join(self.tempdir, "coverage-plan.json")
        plan.write_json(output)
        with open(output, encoding="utf-8") as handle:
            data = json.load(handle)
        assert data["candidate"]["certname"] == "cert-a"
        assert data["coverage_gaps"] == ["gamma.example"]
        assert data["is_safe"] is False
        assert "gamma.example" in data["sites_still_needing_maintenance"]

    def test_render_mentions_blocked_site(self):
        change = coverage.DomainChange(
            "cert-a",
            current_names=set(self.CERT_A_DOMAINS),
            proposed_names={"alpha.example", "beta.example"},
        )
        plan = coverage.evaluate_change(
            change, self._inventory("cert-a"),
            set(self.CERT_A_DOMAINS) | set(self.CERT_B_DOMAINS))
        rendered = plan.render()
        assert "gamma.example" in rendered
        assert "blocked" in rendered


class ApplyDecisionTest(CoverageTestCase):
    """End-to-end behaviour against real lineages and their live symlinks."""

    def _save_successor(self, lineage: storage.RenewableCert, domains: list[str]):
        cert_pem, key_pem, chain_pem = generate_test_cert(domains)
        prior_version = lineage.latest_common_version()
        lineage.save_successor(prior_version, cert_pem, key_pem, chain_pem, self.config)
        return lineage

    def test_approved_change_updates_live_pointer(self):
        lineage = self.lineages["cert-a"]
        before_target = storage.get_link_target(lineage.cert)
        new_domains = ["alpha.example", "beta.example"]  # gamma explicitly removed

        change = coverage.DomainChange(
            "cert-a", set(self.CERT_A_DOMAINS), set(new_domains),
            approved_removals={"gamma.example"})
        maintained = {"alpha.example", "beta.example", "delta.example"}
        plan = coverage.evaluate_change(change, self._inventory("cert-a"), maintained)
        coverage.require_approved_change(plan)

        lineage = self._save_successor(lineage, new_domains)
        lineage.update_all_links_to(lineage.latest_common_version())

        # The live symlink now points at the freshly created version 2 archive files.
        after_target = storage.get_link_target(lineage.cert)
        assert after_target != before_target
        assert after_target.endswith("cert2.pem")
        assert lineage.current_version("cert") == 2
        reloaded = storage.RenewableCert(
            storage.renewal_file_for_certname(self.config, "cert-a"), self.config)
        assert set(map(str, reloaded.sans())) == set(new_domains)

    def test_rejected_change_leaves_live_pointer_untouched(self):
        lineage = self.lineages["cert-a"]
        before_target = storage.get_link_target(lineage.cert)
        new_domains = ["alpha.example", "beta.example"]  # gamma dropped without approval

        change = coverage.DomainChange(
            "cert-a", set(self.CERT_A_DOMAINS), set(new_domains))
        plan = coverage.evaluate_change(
            change, self._inventory("cert-a"),
            set(self.CERT_A_DOMAINS) | set(self.CERT_B_DOMAINS))

        with pytest.raises(errors.CoverageError):
            coverage.require_approved_change(plan)

        # Because the change is refused, no successor is written and live stays at v1.
        assert storage.get_link_target(lineage.cert) == before_target
        assert lineage.current_version("cert") == 1
        # gamma remains a site that still needs maintenance on this machine.
        assert "gamma.example" in plan.sites_still_needing_maintenance()


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
