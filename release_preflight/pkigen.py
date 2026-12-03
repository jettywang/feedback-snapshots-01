# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Synthetic PKI material generator for offline pre-flight drills.

This is deliberately separate from the pre-flight tool itself: on a real
release machine the four materials arrive via independent, audited channels.
The generator only exists so operators can rehearse out-of-order delivery,
including deliberately mismatched pairs.
"""

from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

_DAY = datetime.timedelta(days=1)
_SIGNER_CONFIG_TEMPLATE = {
    "signer": {
        "issuer_cert": "issuer_cert.pem",
        "issuer_key": "issuer_key.pem",
        "root_cert": "root_cert.pem",
    },
    "forensics": {"bundle_dir": "evidence/", "retain_days": 3650},
}


def _self_signed_root(
    subject: str,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _DAY)
        .not_valid_after(now + 3650 * _DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _issue_issuer(
    subject: str, root_cert: x509.Certificate, root_key: ec.EllipticCurvePrivateKey
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _DAY)
        .not_valid_after(now + 365 * _DAY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    return cert, key


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def generate_pair(out_dir: str | Path, version: str) -> dict[str, Path]:
    """Generate a coherent root + issuer + key + signer-config material set."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    root_cert, root_key = _self_signed_root(f"release-root-{version}")
    issuer_cert, issuer_key = _issue_issuer(
        f"release-issuer-{version}", root_cert, root_key
    )

    paths = {
        "issuer_cert": out / "issuer_cert.pem",
        "issuer_key": out / "issuer_key.pem",
        "root_cert": out / "root_cert.pem",
        "signer_config": out / "signer_config.json",
    }
    paths["issuer_cert"].write_bytes(_pem_cert(issuer_cert))
    paths["issuer_key"].write_bytes(_pem_key(issuer_key))
    paths["root_cert"].write_bytes(_pem_cert(root_cert))
    paths["signer_config"].write_text(
        _render_config(version),
        encoding="utf-8",
    )
    return paths


def _render_config(version: str) -> str:
    import json

    config = dict(_SIGNER_CONFIG_TEMPLATE)
    config["version"] = version
    return json.dumps(config, sort_keys=True, indent=2) + "\n"


def generate_orphan_key(out_dir: str | Path, version: str) -> Path:
    """Generate an issuer key whose public half matches no certificate."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    path = out / "issuer_key.pem"
    path.write_bytes(_pem_key(key))
    return path
