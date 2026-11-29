"""Tests for certbot._internal.chain_approval."""
import datetime
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from certbot import util
from certbot._internal import chain_approval
from certbot._internal import san
from certbot.compat import os
import certbot.tests.util as test_util


CERT_LEAF = test_util.load_vector('cert_leaf.pem')
CERT_ISSUER = test_util.load_vector('cert_intermediate_1.pem')
CERT_ALT_ISSUER = test_util.load_vector('cert_intermediate_2.pem')


class LoadApprovalTest(test_util.TempDirTestCase):
    """Tests for chain_approval.load_approval."""

    def test_issuer_only(self):
        approval = chain_approval.load_approval("Pebble Root CA 770683")
        assert approval.issuer_cn == "Pebble Root CA 770683"
        assert approval.top_sha256 is None

    def test_issuer_and_pin(self):
        pin = "AB" * 32
        approval = chain_approval.load_approval(f"Pebble Root CA 770683@{pin}")
        assert approval.issuer_cn == "Pebble Root CA 770683"
        assert approval.top_sha256 == "ab" * 32

    def test_pin_with_separators(self):
        pin = ":".join(["ab"] * 32)
        approval = chain_approval.load_approval(f"Root@{pin}")
        assert approval.top_sha256 == "ab" * 32

    def test_bad_pin(self):
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.load_approval("Root@not-a-hash")

    def test_empty(self):
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.load_approval("   ")

    def test_missing_file(self):
        missing = os.path.join(self.tempdir, "does-not-exist.pem")
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.load_approval(missing)

    def test_chain_file(self):
        chain_path = os.path.join(self.tempdir, "chain.pem")
        with open(chain_path, "wb") as f:
            f.write(CERT_LEAF + CERT_ISSUER)
        approval = chain_approval.load_approval(chain_path)
        assert approval.issuer_cn == "Pebble Root CA 770683"
        expected = chain_approval.cert_fingerprint_sha256(
            x509.load_pem_x509_certificate(CERT_ISSUER))
        assert approval.top_sha256 == expected

    def test_unparseable_chain_file(self):
        chain_path = os.path.join(self.tempdir, "chain.pem")
        with open(chain_path, "w") as f:
            f.write("not a certificate")
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.load_approval(chain_path)


class VerifyChainTest(unittest.TestCase):
    """Tests for chain_approval.verify_chain."""

    def setUp(self):
        self.sans = [san.DNSName("example.com")]
        self.approval = chain_approval.ApprovedChain("Pebble Root CA 770683")

    def test_approved_chain(self):
        chain_approval.verify_chain(CERT_LEAF, CERT_ISSUER, self.sans, self.approval)

    def test_wrong_issuer(self):
        approval = chain_approval.ApprovedChain("Some Other Root")
        with pytest.raises(chain_approval.ChainApprovalError, match="not approved"):
            chain_approval.verify_chain(CERT_LEAF, CERT_ALT_ISSUER, self.sans, approval)

    def test_pin_mismatch(self):
        # A fingerprint for a different certificate must reject a matching chain.
        pin = "ab" * 32
        approval = chain_approval.ApprovedChain("Pebble Root CA 770683", pin)
        with pytest.raises(chain_approval.ChainApprovalError, match="SHA-256"):
            chain_approval.verify_chain(CERT_LEAF, CERT_ISSUER, self.sans, approval)

    def test_pin_match(self):
        pin = chain_approval.cert_fingerprint_sha256(
            x509.load_pem_x509_certificate(CERT_ISSUER))
        approval = chain_approval.ApprovedChain("Pebble Root CA 770683", pin)
        chain_approval.verify_chain(CERT_LEAF, CERT_ISSUER, self.sans, approval)

    def test_wrong_names(self):
        with pytest.raises(chain_approval.ChainApprovalError, match="requested identifiers"):
            chain_approval.verify_chain(
                CERT_LEAF, CERT_ISSUER, [san.DNSName("other.example.com")], self.approval)

    def test_missing_san(self):
        with pytest.raises(chain_approval.ChainApprovalError, match="requested identifiers"):
            chain_approval.verify_chain(CERT_LEAF, CERT_ISSUER, [], self.approval)

    def test_two_valid_chains_distinguished_by_pin(self):
        # Both intermediates are valid signers of the same leaf but chain to
        # different roots. The pin must select exactly one of them.
        leaf = x509.load_pem_x509_certificate(CERT_LEAF)
        issuer_1 = x509.load_pem_x509_certificate(CERT_ISSUER)
        issuer_2 = x509.load_pem_x509_certificate(CERT_ALT_ISSUER)
        # Same key in both cross-signed intermediates.
        assert chain_approval._signature_valid(leaf, issuer_1)  # pylint: disable=protected-access
        assert chain_approval._signature_valid(leaf, issuer_2)  # pylint: disable=protected-access
        pin_2 = chain_approval.cert_fingerprint_sha256(issuer_2)
        approval = chain_approval.ApprovedChain("Pebble Root CA 0cc6f0", pin_2)
        chain_approval.verify_chain(CERT_LEAF, CERT_ALT_ISSUER, self.sans, approval)
        # The same shape of chain but signed by a differently-named root.
        pin_1 = chain_approval.cert_fingerprint_sha256(issuer_1)
        approval_same_issuer = chain_approval.ApprovedChain(
            "Pebble Root CA 0cc6f0", pin_1)
        with pytest.raises(chain_approval.ChainApprovalError, match="not approved"):
            chain_approval.verify_chain(
                CERT_LEAF, CERT_ISSUER, self.sans, approval_same_issuer)

    def test_leaf_not_signed_by_intermediate(self):
        key = ec.generate_private_key(ec.SECP256R1())
        foreign = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(x509.Name([]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2050, 1, 1))
            .sign(key, hashes.SHA256())
        )
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.verify_chain(
                foreign.public_bytes(serialization.Encoding.PEM),
                CERT_ISSUER, [], self.approval)

    def test_empty_chain(self):
        with pytest.raises(chain_approval.ChainApprovalError, match="parse"):
            chain_approval.verify_chain(CERT_LEAF, b"", self.sans, self.approval)

    def test_garbage_cert(self):
        with pytest.raises(chain_approval.ChainApprovalError, match="parse"):
            chain_approval.verify_chain(b"garbage", CERT_ISSUER, self.sans, self.approval)


    def test_wildcard_csr_names(self):
        # ACME authorization identifiers strip the wildcard prefix, so the
        # literal wildcard name must come from the CSR.
        root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(
            x509.NameOID.COMMON_NAME, "Test Root")])
        root = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2050, 1, 1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                           critical=True)
            .sign(root_key, hashes.SHA256())
        )
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(root_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2050, 1, 1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("*.example.com")]), critical=False)
            .sign(root_key, hashes.SHA256())
        )
        csr_pem = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("*.example.com")]), critical=False)
            .sign(leaf_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
        )
        csr = util.CSR(file=None, data=csr_pem, form="pem")
        approval = chain_approval.ApprovedChain("Test Root")
        leaf_pem = leaf.public_bytes(serialization.Encoding.PEM)
        root_pem = root.public_bytes(serialization.Encoding.PEM)

        csr_names = chain_approval._csr_names(csr)  # pylint: disable=protected-access
        assert csr_names == {"*.example.com"}
        # The stripped authorization name alone does not match the certificate.
        with pytest.raises(chain_approval.ChainApprovalError, match="identifiers"):
            chain_approval.verify_chain(
                leaf_pem, root_pem, [san.DNSName("example.com")], approval)
        # The literal CSR names do.
        chain_approval.verify_chain(
            leaf_pem, root_pem, [san.DNSName("example.com")], approval,
            csr_names=csr_names)


    def test_allow_subset_rejects_extra_names(self):
        # A subset may be smaller, but never contain names that were not asked for.
        with pytest.raises(chain_approval.ChainApprovalError, match="unexpected"):
            chain_approval.verify_chain(
                CERT_LEAF, CERT_ISSUER, [san.DNSName("other.example.com")],
                self.approval, csr_names={"other.example.com", "third.example.com"},
                allow_subset=True)
        chain_approval.verify_chain(
            CERT_LEAF, CERT_ISSUER, [], self.approval,
            csr_names={"example.com", "third.example.com"}, allow_subset=True)

class EnforceTest(unittest.TestCase):
    """Tests for chain_approval.enforce."""

    def test_no_requirement(self):
        config = mock.MagicMock(require_chain=None)
        chain_approval.enforce(config, CERT_LEAF, CERT_ISSUER, [san.DNSName("example.com")])

    def test_requirement_missing_attribute(self):
        config = mock.MagicMock(spec=[])
        chain_approval.enforce(config, CERT_LEAF, CERT_ISSUER, [san.DNSName("example.com")])

    def test_rejected(self):
        config = mock.MagicMock(require_chain="Some Other Root")
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.enforce(
                config, CERT_LEAF, CERT_ISSUER, [san.DNSName("example.com")])

    def test_accepted(self):
        config = mock.MagicMock(require_chain="Pebble Root CA 770683")
        chain_approval.enforce(
            config, CERT_LEAF, CERT_ISSUER, [san.DNSName("example.com")])


if __name__ == '__main__':
    unittest.main()


class EnforceFilesTest(test_util.TempDirTestCase):
    """Tests for chain_approval.enforce_files."""

    def setUp(self):
        super().setUp()
        self.cert_path = os.path.join(self.tempdir, "cert.pem")
        self.chain_path = os.path.join(self.tempdir, "chain.pem")
        with open(self.cert_path, "wb") as f:
            f.write(CERT_LEAF)
        with open(self.chain_path, "wb") as f:
            f.write(CERT_ISSUER)

    def test_no_requirement(self):
        config = mock.MagicMock(require_chain=None)
        chain_approval.enforce_files(
            config, self.cert_path, self.chain_path, [san.DNSName("example.com")])

    def test_accepted(self):
        config = mock.MagicMock(require_chain="Pebble Root CA 770683")
        chain_approval.enforce_files(
            config, self.cert_path, self.chain_path, [san.DNSName("example.com")])

    def test_rejected(self):
        config = mock.MagicMock(require_chain="Some Other Root")
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.enforce_files(
                config, self.cert_path, self.chain_path, [san.DNSName("example.com")])

    def test_missing_path(self):
        config = mock.MagicMock(require_chain="Pebble Root CA 770683")
        with pytest.raises(chain_approval.ChainApprovalError):
            chain_approval.enforce_files(
                config, None, self.chain_path, [san.DNSName("example.com")])
