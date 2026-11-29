#!/usr/bin/env python
"""Local demonstration of --require-chain chain selection and rejection.

This script builds a throwaway Certbot configuration directory, registers a
previous (still valid) certificate for the site, then simulates two issuance
results for the same site:

1. an approved chain, which switches the live target and runs the deploy hook;
2. a different but otherwise valid chain, which is rejected: the live target
   stays on the approved certificate, and the deploy hook is not run.

No network access or real ACME server is involved; certificates are generated
locally with ``cryptography`` and are only meant for this demo.

Run it from the repository root with::

    .venv/bin/python tools/chain_approval_demo.py
"""
import datetime
import os
import shutil
import sys
import tempfile
from typing import Optional
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certbot import configuration
from certbot import util
from certbot._internal import chain_approval
from certbot._internal import cli
from certbot._internal import renewal
from certbot._internal import storage
from certbot._internal.plugins import disco

DOMAIN = "public.example.com"
OLD_ROOT_CN = "Old Root CA"
APPROVED_ROOT_CN = "Approved Root CA 2026"
OTHER_ROOT_CN = "Other Valid Root CA 2026"


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _build_cert(subject_cn: str, issuer_cn: str, public_key, signing_key,
                not_before: datetime.datetime, not_after: datetime.datetime,
                is_ca: bool, dns_names: Optional[list[str]] = None,
                authority_key: Optional[x509.Certificate] = None) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]),
            critical=False,
        )
    if authority_key is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                authority_key.public_key()),
            critical=False,
        )
    return builder.sign(signing_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _private_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


def _make_bundle():
    """Create a previous site certificate, plus two valid chains for a new one."""
    now = datetime.datetime.now(datetime.timezone.utc)
    old_root_key, approved_root_key, other_root_key = _key(), _key(), _key()

    old_root = _build_cert(OLD_ROOT_CN, OLD_ROOT_CN, old_root_key.public_key(),
                           old_root_key, now - datetime.timedelta(days=30),
                           now + datetime.timedelta(days=365), is_ca=True)
    old_leaf_key = _key()
    old_leaf = _build_cert(DOMAIN, OLD_ROOT_CN, old_leaf_key.public_key(), old_root_key,
                           now - datetime.timedelta(days=30),
                           now + datetime.timedelta(days=30), is_ca=False,
                           dns_names=[DOMAIN], authority_key=old_root)

    approved_root = _build_cert(APPROVED_ROOT_CN, APPROVED_ROOT_CN,
                                approved_root_key.public_key(), approved_root_key,
                                now - datetime.timedelta(days=30),
                                now + datetime.timedelta(days=365), is_ca=True)
    other_root = _build_cert(OTHER_ROOT_CN, OTHER_ROOT_CN, other_root_key.public_key(),
                             other_root_key, now - datetime.timedelta(days=30),
                             now + datetime.timedelta(days=365), is_ca=True)

    # One intermediate key cross-signed by both roots: the new leaf verifies
    # against either chain, which is exactly the decision --require-chain makes.
    intermediate_key = _key()
    approved_intermediate = _build_cert(
        "Shared Intermediate CA", APPROVED_ROOT_CN, intermediate_key.public_key(),
        approved_root_key, now - datetime.timedelta(days=30),
        now + datetime.timedelta(days=365), is_ca=True, authority_key=approved_root)
    other_intermediate = _build_cert(
        "Shared Intermediate CA", OTHER_ROOT_CN, intermediate_key.public_key(),
        other_root_key, now - datetime.timedelta(days=30),
        now + datetime.timedelta(days=365), is_ca=True, authority_key=other_root)

    new_leaf_key = _key()
    new_leaf = _build_cert(DOMAIN, "Shared Intermediate CA", new_leaf_key.public_key(),
                           intermediate_key, now - datetime.timedelta(minutes=5),
                           now + datetime.timedelta(days=90), is_ca=False,
                           dns_names=[DOMAIN], authority_key=approved_intermediate)

    return {
        "old_cert": _pem(old_leaf),
        "old_chain": _pem(old_root),
        "old_key": _private_pem(old_leaf_key),
        "new_cert": _pem(new_leaf),
        "approved_chain": _pem(approved_intermediate),
        "other_chain": _pem(other_intermediate),
        "new_key": _private_pem(new_leaf_key),
        "approved_top": approved_intermediate,
    }


class DeployRecorder:
    """Deploy hook that records the live target it was notified about."""

    def __init__(self, log_path: str):
        self.log_path = log_path

    def __call__(self, config, sans, lineage_path):
        target = os.path.join(lineage_path, "fullchain.pem")
        actual = os.path.realpath(target) if os.path.exists(target) else "<missing>"
        issuer = "<unreadable>"
        if os.path.exists(target):
            with open(target, "rb") as f:
                chain = x509.load_pem_x509_certificates(f.read())
            issuer = chain_approval._common_name(chain[-1].issuer)  # pylint: disable=protected-access
        with open(self.log_path, "a") as f:
            f.write(f"deploy-hook: live={actual} topmost-issuer={issuer}\n")
        print(f"  deploy-hook saw live target {actual} (topmost issuer {issuer})")


def _make_config(config_dir: str, work_dir: str) -> configuration.NamespaceConfig:
    plugins = disco.PluginsRegistry.find_all()
    return cli.prepare_and_parse_args(plugins, [
        "certonly", "--config-dir", config_dir, "--work-dir", work_dir,
        "--logs-dir", os.path.join(work_dir, "logs"),
        "-a", "manual", "-m", "demo@example.com", "--agree-tos",
        "--non-interactive", "--no-random-sleep-on-renew", "-d", DOMAIN,
    ])


def _simulate_issuance(config, lineage, cert_pem: bytes, chain_pem: bytes,
                       key_pem: bytes, recorder: DeployRecorder) -> None:
    """Run a renewal with a canned issuance result.

    The shim mirrors what ``Client.obtain_certificate`` does: it verifies the
    issued chain against ``--require-chain`` and raises before returning.
    """

    class CannedClient:
        def obtain_certificate(self, sans, old_keypath=None):
            chain_approval.enforce(config, cert_pem, chain_pem, sans)
            return cert_pem, chain_pem, util.Key(file=None, pem=key_pem), None

    with mock.patch("certbot._internal.renewal.hooks.deploy_hook", side_effect=recorder):
        renewal.renew_cert(config, None, CannedClient(), lineage)


def _describe_live(lineage, label: str) -> None:
    with open(lineage.current_target("fullchain"), "rb") as f:
        chain = x509.load_pem_x509_certificates(f.read())
    issuer = chain_approval._common_name(chain[-1].issuer)  # pylint: disable=protected-access
    print(f"{label}: live -> {os.path.basename(lineage.current_target('fullchain'))}, "
          f"leaf CN {chain_approval._common_name(chain[0].subject)}, "  # pylint: disable=protected-access
          f"topmost issuer {issuer}")


def main() -> int:
    root = tempfile.mkdtemp(prefix="certbot-chain-demo-")
    config_dir = os.path.join(root, "config")
    work_dir = os.path.join(root, "work")
    try:
        bundle = _make_bundle()
        config = _make_config(config_dir, work_dir)

        # The previous, still valid certificate that the public site uses today.
        lineage = storage.RenewableCert.new_lineage(
            DOMAIN, bundle["old_cert"], bundle["old_key"], bundle["old_chain"], config)
        print(f"previous certificate registered: {lineage.live_dir}")
        _describe_live(lineage, "start   ")

        # The approved chain is pinned by the topmost certificate's fingerprint.
        pin = chain_approval.cert_fingerprint_sha256(bundle["approved_top"])
        config.require_chain = f"{APPROVED_ROOT_CN}@{pin}"
        config.preferred_chain = APPROVED_ROOT_CN
        print(f"approved chain: issuer {APPROVED_ROOT_CN!r}, "
              f"topmost fingerprint {pin}")

        log_path = os.path.join(root, "deploy.log")
        recorder = DeployRecorder(log_path)

        print("\ncase 1: CA returns the approved chain")
        _simulate_issuance(config, lineage, bundle["new_cert"],
                           bundle["approved_chain"], bundle["new_key"], recorder)
        _describe_live(lineage, "switched")

        print("\ncase 2: CA returns the other valid chain")
        try:
            _simulate_issuance(config, lineage, bundle["new_cert"],
                               bundle["other_chain"], bundle["new_key"], recorder)
        except chain_approval.ChainApprovalError as e:
            print(f"  rejected: {e}")
        _describe_live(lineage, "still   ")

        print(f"\narchived certificate versions still present: "
              f"{lineage.available_versions('cert')}")

        print("\ndeploy-hook log:")
        if os.path.exists(log_path):
            with open(log_path) as f:
                print(f.read().rstrip())
        else:
            print("  (no deploy-hook ran)")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
