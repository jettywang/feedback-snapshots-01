#!/usr/bin/env python3
"""Build two overlapping test certificates and preview an approve/reject decision.

This is a self-contained demonstration of certbot._internal.coverage. It creates a
temporary Certbot-style archive containing two partially overlapping lineages and then
shows:

  1. rejecting a change that drops a domain covered nowhere else (live pointer stays put
     and the site is reported as still needing maintenance), and
  2. approving an equivalent change (the live symlink is advanced to the new version).

Run it with the repository virtualenv, for example:

    .venv/bin/python tools/coverage_preview_demo.py
"""
import datetime
import shutil
import tempfile
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography import x509

from certbot import configuration
from certbot import errors
from certbot._internal import constants
from certbot._internal import coverage
from certbot._internal import storage


def make_cert(domains):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domains[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]),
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
    return cert_pem, key_pem, b""


def make_config(config_dir):
    config = configuration.NamespaceConfig(
        mock.MagicMock(**dict(constants.CLI_DEFAULTS)))
    config.set_argument_sources({})
    config.namespace.verb = "certonly"
    config.namespace.config_dir = config_dir
    config.namespace.work_dir = config_dir + "/work"
    config.namespace.logs_dir = config_dir + "/logs"
    config.namespace.server = "https://example.com"
    return config


def new_lineage(config, name, domains):
    cert_pem, key_pem, chain_pem = make_cert(domains)
    with mock.patch("certbot._internal.storage.relevant_values") as mock_rv:
        mock_rv.side_effect = lambda cfg: cfg.to_dict()
        return storage.RenewableCert.new_lineage(name, cert_pem, key_pem, chain_pem, config)


def main():
    config_dir = tempfile.mkdtemp(prefix="coverage-demo-")
    try:
        config = make_config(config_dir)
        cert_a_domains = ["alpha.example", "beta.example", "gamma.example"]
        cert_b_domains = ["beta.example", "delta.example"]
        lineage_a = new_lineage(config, "cert-a", cert_a_domains)
        new_lineage(config, "cert-b", cert_b_domains)
        maintained = set(cert_a_domains) | set(cert_b_domains)
        proposed = ["alpha.example", "beta.example"]  # gamma would be dropped

        print("Temporary archive:", config_dir)
        print("cert-a covers:", cert_a_domains)
        print("cert-b covers:", cert_b_domains)
        print()

        inventory = coverage.CoverageInventory.from_config(config, "cert-a")
        print("== Decision 1: reject the change (no approval) ==")
        rejected = coverage.DomainChange("cert-a", set(cert_a_domains), set(proposed))
        plan = coverage.evaluate_change(rejected, inventory, maintained)
        print(plan.render())
        try:
            coverage.require_approved_change(plan)
        except errors.CoverageError as error:
            print("blocked ->", error)
        print("live cert still points at:", storage.get_link_target(lineage_a.cert))
        print("sites still needing maintenance:",
              sorted(plan.sites_still_needing_maintenance()))
        print()

        print("== Decision 2: approve the gamma removal ==")
        approved = coverage.DomainChange(
            "cert-a", set(cert_a_domains), set(proposed),
            approved_removals={"gamma.example"})
        plan = coverage.evaluate_change(
            approved, inventory,
            maintained - {"gamma.example"})
        print(plan.render())
        coverage.require_approved_change(plan)

        cert_pem, key_pem, chain_pem = make_cert(proposed)
        prior = lineage_a.latest_common_version()
        version = lineage_a.save_successor(prior, cert_pem, key_pem, chain_pem, config)
        lineage_a.update_all_links_to(version)
        print("approved -> live cert now points at:",
              storage.get_link_target(lineage_a.cert))
        reloaded = storage.RenewableCert(
            storage.renewal_file_for_certname(config, "cert-a"), config)
        print("cert-a now covers:", sorted(map(str, reloaded.sans())))
    finally:
        shutil.rmtree(config_dir)


if __name__ == "__main__":
    main()
