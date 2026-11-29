"""Pre-deployment verification that a certificate chain is the approved one."""
import hashlib
import logging
import re
from typing import Iterable
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from certbot import errors
from certbot import util
from certbot._internal import san
from certbot.compat import os

logger = logging.getLogger(__name__)

_HEX_PIN_RE = re.compile(r"^[0-9a-f]{64}$")
_PEM_MARKER = "-----BEGIN CERTIFICATE-----"


class ChainApprovalError(errors.Error):
    """The obtained certificate chain is not the chain that was approved."""


class ApprovedChain:
    """Description of the chain that is allowed to be deployed.

    :ivar str issuer_cn: Subject Common Name of the root that must have issued
        the topmost certificate of the chain.
    :ivar str top_sha256: Optional SHA-256 fingerprint of the DER-encoded
        topmost certificate. This distinguishes cross-signed certificates that
        share a key (and therefore an SPKI) but chain to different roots.
    """

    def __init__(self, issuer_cn: str, top_sha256: Optional[str] = None) -> None:
        self.issuer_cn = issuer_cn
        self.top_sha256 = top_sha256

    def __repr__(self) -> str:
        pin = f", top_sha256={self.top_sha256}" if self.top_sha256 else ""
        return f"ApprovedChain(issuer_cn={self.issuer_cn!r}{pin})"


def _common_name(name: x509.Name) -> Optional[str]:
    """Return the first Subject Common Name in name, if any."""
    common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return common_names[0].value if common_names else None


def cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    """Return the SHA-256 fingerprint of a certificate's DER encoding."""
    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()


def _normalize_pin(pin: str) -> str:
    """Normalize a user-supplied SHA-256 fingerprint to lowercase hex."""
    normalized = re.sub(r"[\s:]", "", pin).lower()
    if not _HEX_PIN_RE.match(normalized):
        raise ChainApprovalError(
            "The SHA-256 fingerprint in --require-chain must be 64 hexadecimal "
            f"characters, but got: {pin!r}"
        )
    return normalized


def load_approval(require_chain: str) -> ApprovedChain:
    """Parse the value of --require-chain into an :class:`ApprovedChain`.

    Accepted forms:

    * ``<issuer CN>``: require the topmost certificate of the chain to be
      issued by a root with this Subject Common Name.
    * ``<issuer CN>@<sha256 fingerprint>``: additionally pin the topmost
      certificate by its SHA-256 fingerprint. This is needed when cross-signed
      certificates share a key and issuer but chain to different roots.
    * A path to a PEM file containing the approved chain. The topmost
      certificate in the file supplies both the issuer name and the pin.

    :param str require_chain: raw --require-chain value
    :returns: the parsed approval
    :rtype: ApprovedChain
    :raises ChainApprovalError: if the value is malformed or the file is unusable
    """
    value = (require_chain or "").strip()
    if not value:
        raise ChainApprovalError("--require-chain requires a non-empty value.")

    if os.path.isfile(value):
        with open(value, "rb") as f:
            pem_data = f.read()
        try:
            certs = x509.load_pem_x509_certificates(pem_data)
        except ValueError as e:
            raise ChainApprovalError(
                f"Could not parse the approved chain file {value!r}: {e}"
            )
        if not certs:
            raise ChainApprovalError(
                f"The approved chain file {value!r} does not contain a certificate."
            )
        top_cert = certs[-1]
        issuer_cn = _common_name(top_cert.issuer)
        if issuer_cn is None:
            raise ChainApprovalError(
                f"The topmost certificate in the approved chain file {value!r} has no "
                "issuer Common Name."
            )
        return ApprovedChain(issuer_cn, cert_fingerprint_sha256(top_cert))

    if os.sep in value or value.endswith(".pem") or _PEM_MARKER in value:
        raise ChainApprovalError(
            f"The approved chain file {value!r} does not exist or is not a file."
        )

    issuer_cn, separator, pin = value.partition("@")
    issuer_cn = issuer_cn.strip()
    if not issuer_cn:
        raise ChainApprovalError(
            "--require-chain must start with the issuer Common Name of the approved chain."
        )
    return ApprovedChain(issuer_cn, _normalize_pin(pin) if separator else None)


def _signature_valid(child: x509.Certificate, parent: x509.Certificate) -> bool:
    """Return True if parent's key produced child's signature.

    This checks only the cryptographic signature; issuer names and CA
    constraints are checked separately by :func:`_verify_cert_signature`.
    """
    key = parent.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(
                child.signature,
                child.tbs_certificate_bytes,
                child.signature_algorithm_parameters,
                child.signature_hash_algorithm,
            )
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(
                child.signature,
                child.tbs_certificate_bytes,
                ec.ECDSA(child.signature_hash_algorithm),
            )
        elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key.verify(child.signature, child.tbs_certificate_bytes)
        else:
            raise ChainApprovalError(
                "Unsupported public key type on CA certificate "
                f"{_describe(parent)}: {type(key).__name__}"
            )
    except InvalidSignature:
        return False
    return True


def _verify_cert_signature(child: x509.Certificate, parent: x509.Certificate) -> None:
    """Verify that parent signed child, and that parent is a CA."""
    if child.issuer != parent.subject:
        raise ChainApprovalError(
            "The certificate chain is not correctly ordered: "
            f"{_describe(child)} names issuer {_name(child.issuer)!r}, but the next "
            f"certificate's subject is {_name(parent.subject)!r}."
        )

    try:
        basic_constraints = parent.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        raise ChainApprovalError(
            f"The chain certificate {_describe(parent)} does not contain Basic Constraints."
        )
    if not basic_constraints.ca:
        raise ChainApprovalError(
            f"The chain certificate {_describe(parent)} is not a CA certificate."
        )

    if not _signature_valid(child, parent):
        raise ChainApprovalError(
            f"The certificate {_describe(child)} was not signed by "
            f"{_describe(parent)}."
        )


def _name(name: x509.Name) -> Optional[str]:
    """Best-effort human-readable name for a certificate name."""
    return _common_name(name) or name.rfc4514_string()


def _describe(cert: x509.Certificate) -> str:
    """Short human-readable description of a certificate."""
    return f"{_name(cert.subject)!r} (serial {cert.serial_number:x})"


def _certificate_names(cert: x509.Certificate) -> set[str]:
    """Return all DNS and IP identifiers in a certificate as strings."""
    domains, ip_addresses = san.from_x509(cert.subject, cert.extensions)
    return {str(name) for name in san.join(domains, ip_addresses)}


def _requested_names(requested_sans: Iterable[san.SAN]) -> set[str]:
    return {str(name) for name in requested_sans}


def _csr_names(csr: util.CSR) -> set[str]:
    """Return the identifiers requested by a CSR.

    Wildcard names appear literally (``*.example.com``) in the CSR, unlike
    ACME authorization identifiers where the wildcard prefix is stripped.
    """
    if csr.form == "der":
        request = x509.load_der_x509_csr(csr.data)
    else:
        request = x509.load_pem_x509_csr(csr.data)
    domains, ip_addresses = san.from_x509(request.subject, request.extensions)
    return {str(name) for name in san.join(domains, ip_addresses)}


def verify_chain(cert_pem: bytes, chain_pem: bytes,
                 requested_sans: Iterable[san.SAN],
                 approval: ApprovedChain,
                 csr_names: Optional[set[str]] = None,
                 allow_subset: bool = False) -> None:
    """Verify that the certificate and chain match the approved chain.

    The check covers:

    * The certificate names exactly match the identifiers that were requested.
    * Every certificate in the chain is signed by the next certificate.
    * Every signing certificate is a CA.
    * The topmost certificate is issued by the approved root, and, when a
      fingerprint is configured, that exact topmost certificate is approved.

    :param bytes cert_pem: PEM-encoded leaf certificate
    :param bytes chain_pem: PEM-encoded chain (intermediates, leaf-adjacent first)
    :param requested_sans: identifiers that were requested
    :type requested_sans: iterable of `certbot._internal.san.SAN`
    :param ApprovedChain approval: the approved chain description
    :param csr_names: identifiers literally present in the CSR. When given,
        these are authoritative over ACME authorization identifiers, which
        report wildcard names without the ``*.`` prefix.
    :param allow_subset: whether a certificate covering a strict subset of the
        requested identifiers is expected (``--allow-subset-of-names``)
    :raises ChainApprovalError: if any part of the check fails
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except ValueError as e:
        raise ChainApprovalError(f"Could not parse the issued certificate: {e}")

    try:
        chain = x509.load_pem_x509_certificates(chain_pem)
    except ValueError as e:
        raise ChainApprovalError(f"Could not parse the issued certificate chain: {e}")
    if not chain:
        raise ChainApprovalError("The issued certificate chain is empty.")

    actual_names = _certificate_names(cert)
    expected_names = csr_names if csr_names is not None else _requested_names(requested_sans)
    names_ok = actual_names == expected_names
    if not names_ok and allow_subset and csr_names is not None:
        # With --allow-subset-of-names the CA may issue for fewer identifiers
        # than the CSR asked for, but never for names that were not requested.
        names_ok = actual_names < expected_names
    if not names_ok:
        missing = sorted(expected_names - actual_names)
        unexpected = sorted(actual_names - expected_names)
        details = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if unexpected:
            details.append("unexpected " + ", ".join(unexpected))
        raise ChainApprovalError(
            "The issued certificate does not cover exactly the requested identifiers "
            f"({'; '.join(details)})."
        )

    _verify_cert_signature(cert, chain[0])
    for child, parent in zip(chain, chain[1:]):
        _verify_cert_signature(child, parent)

    top_cert = chain[-1]
    actual_issuer_cn = _common_name(top_cert.issuer)
    if actual_issuer_cn != approval.issuer_cn:
        raise ChainApprovalError(
            "The issued certificate chain is not approved for deployment: expected a "
            f"chain ending at a certificate issued by {approval.issuer_cn!r}, but the "
            f"topmost certificate is {_describe(top_cert)} issued by "
            f"{actual_issuer_cn!r}."
        )

    if approval.top_sha256:
        actual_pin = cert_fingerprint_sha256(top_cert)
        if actual_pin != approval.top_sha256:
            raise ChainApprovalError(
                "The issued certificate chain is not approved for deployment: the "
                "topmost certificate does not match the approved chain. Expected "
                f"certificate SHA-256 {approval.top_sha256}, got {actual_pin} "
                f"for {_describe(top_cert)}."
            )

    logger.info(
        "Certificate chain approved for deployment: %s, issued by %s.",
        _describe(top_cert), approval.issuer_cn,
    )


def enforce(config, cert_pem: bytes, chain_pem: bytes,
            requested_sans: Iterable[san.SAN],
            csr: Optional[util.CSR] = None) -> None:
    """Run the pre-deployment chain check when --require-chain is configured.

    :param config: Certbot configuration
    :type config: `certbot.configuration.NamespaceConfig`
    :param bytes cert_pem: PEM-encoded leaf certificate
    :param bytes chain_pem: PEM-encoded chain
    :param requested_sans: identifiers that were requested
    :type requested_sans: iterable of `certbot._internal.san.SAN`
    :param csr: the CSR sent to the CA, used to recover literal wildcard names
    :type csr: `certbot.util.CSR` or None
    :raises ChainApprovalError: if the chain is not the approved one
    """
    require_chain = getattr(config, "require_chain", None)
    if not require_chain:
        return
    approval = load_approval(require_chain)
    csr_names = _csr_names(csr) if csr is not None else None
    verify_chain(cert_pem, chain_pem, requested_sans, approval, csr_names,
                 allow_subset=getattr(config, "allow_subset_of_names", False))


def enforce_files(config, cert_path: Optional[str], chain_path: Optional[str],
                  requested_sans: Iterable[san.SAN]) -> None:
    """Run the pre-deployment chain check on files that are about to be installed.

    :param config: Certbot configuration
    :type config: `certbot.configuration.NamespaceConfig`
    :param cert_path: path to the PEM leaf certificate
    :param chain_path: path to the PEM chain
    :param requested_sans: identifiers that were requested
    :type requested_sans: iterable of `certbot._internal.san.SAN`
    :raises ChainApprovalError: if the files are not the approved chain
    """
    if not getattr(config, "require_chain", None):
        return
    if not cert_path or not chain_path:
        raise ChainApprovalError(
            "Cannot verify the approved chain: the certificate or chain path is missing."
        )
    try:
        with open(cert_path, "rb") as f:
            cert_pem = f.read()
        with open(chain_path, "rb") as f:
            chain_pem = f.read()
    except OSError as e:
        raise ChainApprovalError(f"Could not read the certificate files to verify: {e}")
    enforce(config, cert_pem, chain_pem, requested_sans)
