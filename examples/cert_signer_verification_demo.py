"""Demo: certificate-aware JWS signer verification.

This script is fully self-contained and generates **two temporary
key/certificate pairs** in a throw-away directory, then signs a JWS whose
header carries the certificate chain (``x5c``).

The chain validation component is replaced by a deterministic
:class:`josepy.StubChainVerifier` (the "verification double") so the demo
needs no real PKI, while still exercising the same convergence point
(:meth:`josepy.jws.JWS.verify_signer`) used in production.

It prints the three outcomes requested by the backend team:

1. certificate valid **and** key binding matches  -> approved signer;
2. certificate material missing/insufficient      -> accurately flagged;
3. chain valid but the signing key is a different  -> binding mismatch.

The legacy, certificate-free ``JWS.verify()`` path is shown first to prove
pure public-key mode keeps working unchanged.
"""

import datetime
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import josepy
from josepy import jwa, jwk
from josepy.jws import JWS

PAYLOAD = b"backend-event: signer verification demo"


def _self_signed_cn(cn, key, not_after_days=365):
    """Build a minimal self-signed certificate for ``key``."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=not_after_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def _write_pem(path, material):
    Path(path).write_bytes(material)


def generate_material(directory):
    """Create two independent RSA key/certificate pairs on disk."""
    pairs = {}
    for label, cn in (("approved", "approved-signer.example"), ("other", "other-signer.example")):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = _self_signed_cn(cn, private)
        key_path = Path(directory) / f"{label}_key.pem"
        cert_path = Path(directory) / f"{label}_cert.pem"
        _write_pem(
            key_path,
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ),
        )
        _write_pem(cert_path, cert.public_bytes(serialization.Encoding.PEM))
        pairs[label] = {
            "jwk": jwk.JWKRSA(key=private),
            "cert": cert,
            "key_path": str(key_path),
            "cert_path": str(cert_path),
        }
    return pairs


def sign_with_cert(private_jwk, leaf_cert):
    """Sign a JWS embedding the public JWK and the x5c chain."""
    return JWS.sign(
        payload=PAYLOAD,
        key=private_jwk,
        alg=jwa.RS256,
        x5c=(leaf_cert,),
    )


def print_result(title, result):
    print(f"--- {title} ---")
    print(f"  signature_valid : {result.signature_valid}")
    print(f"  chain.status    : {result.chain.status.value} ({result.chain.reason})")
    print(f"  binding.status  : {result.binding.status.value} ({result.binding.reason})")
    print(f"  approved        : {result.approved}")
    print()


def main():
    with tempfile.TemporaryDirectory(prefix="jws-signer-demo-") as directory:
        material = generate_material(directory)
        approved = material["approved"]
        other = material["other"]
        print(f"Generated temporary material in {directory}\n")

        # Legacy pure public-key mode: unchanged, no certificates involved.
        plain_jws = JWS.sign(payload=PAYLOAD, key=approved["jwk"], alg=jwa.RS256)
        print("--- Pure public-key mode (legacy) ---")
        print(f"  JWS.verify()    : {plain_jws.verify()}")
        print()

        # The verification double only trusts the approved leaf certificate.
        verifier = josepy.StubChainVerifier(approved_leaves=(approved["cert"],))

        # 1. cert valid + binding match -> approved
        good_jws = sign_with_cert(approved["jwk"], approved["cert"])
        print_result(
            "1. certificate valid AND key bound",
            good_jws.verify_signer(verifier),
        )

        # 2. certificate material missing -> insufficient, cannot decide
        missing_jws = JWS.sign(payload=PAYLOAD, key=approved["jwk"], alg=jwa.RS256)
        print_result(
            "2. certificate material absent",
            missing_jws.verify_signer(verifier),
        )

        # 3. the chain is a valid approved signer, but the JWS was actually
        #    signed with a *different* key. The header carries that other
        #    public JWK, so the cryptographic signature itself is valid, yet it
        #    does not bind to the leaf certificate -> binding mismatch.
        swapped_jws = sign_with_cert(other["jwk"], approved["cert"])
        print_result(
            "3. chain valid but signing key does not bind to leaf",
            swapped_jws.verify_signer(verifier),
        )


if __name__ == "__main__":
    main()
