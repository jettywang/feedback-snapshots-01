"""Build disposable Certbot-like trees for the read-only forensic scanner.

Every builder writes under the caller-provided root. It never calls Certbot's
storage layer, so the fixture cannot accidentally exercise _fix_symlinks().
"""
from __future__ import annotations

import datetime
import os
import shutil
from pathlib import Path

KINDS = ("cert", "privkey", "chain", "fullchain")
FIXED_TIME = datetime.datetime(2026, 11, 20, 10, 0, 0, tzinfo=datetime.timezone.utc)
_CERT_CACHE: dict[int, str] = {}


def _certificate_pem(version: int) -> str:
    """Generate a small self-signed certificate so metadata is realistic."""
    if version in _CERT_CACHE:
        return _CERT_CACHE[version]
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
        not_before = datetime.datetime(2026, 11, 20, tzinfo=datetime.timezone.utc)
        not_after = datetime.datetime(2027, 2, 18, tzinfo=datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(1000 + version)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), False)
            .sign(key, hashes.SHA256())
        )
        pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    except ImportError:
        pem = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBfTCCASegAwIBAgIJAJ7Z2b0m6h0zMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNV\n"
            "-----END CERTIFICATE-----\n"
        )
    _CERT_CACHE[version] = pem
    return pem


def _write(path: Path, content: str, mtime: datetime.datetime | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mtime is not None:
        ns = int(mtime.timestamp() * 1_000_000_000)
        os.utime(path, ns=(ns, ns))


def _set_link_time(link: Path, when: datetime.datetime) -> None:
    try:
        ns = int(when.timestamp() * 1_000_000_000)
        os.utime(link, ns=(ns, ns), follow_symlinks=False)
    except (NotImplementedError, OSError):
        pass


def _version_tree(
    root: Path,
    name: str,
    version: int,
    write_live: bool = True,
    when: datetime.datetime | None = None,
) -> None:
    when = when or FIXED_TIME + datetime.timedelta(days=version - 1)
    archive = root / "archive" / name
    live = root / "live" / name
    archive.mkdir(parents=True, exist_ok=True)
    live.mkdir(parents=True, exist_ok=True)
    pem = _certificate_pem(version)
    for kind in KINDS:
        _write(archive / f"{kind}{version}.pem", pem, when)
    if write_live:
        for kind in KINDS:
            link = live / f"{kind}.pem"
            if link.is_symlink() or link.exists():
                link.unlink()
            os.symlink(os.path.relpath(archive / f"{kind}{version}.pem", live), link)
            _set_link_time(link, when)
    _write(live / "README", "fixture live directory\n", when)


def _version_without(
    root: Path, name: str, version: int, omitted: str, when: datetime.datetime
) -> None:
    """Write a version with one PEM missing, simulating an interrupted write."""
    archive = root / "archive" / name
    archive.mkdir(parents=True, exist_ok=True)
    for kind in KINDS:
        if kind == omitted:
            continue
        _write(archive / f"{kind}{version}.pem", _certificate_pem(version), when)


def write_renewal_conf(
    root: Path,
    name: str,
    deploy_hook: str = "",
) -> Path:
    """Write renewal/<name>.conf declaring live paths and optional renew_hook."""
    config_dir = root / "renewal"
    config_dir.mkdir(parents=True, exist_ok=True)
    live = root / "live" / name
    lines = [f"archive_dir = {root / 'archive' / name}"]
    for kind in KINDS:
        lines.append(f"{kind} = {live / (kind + '.pem')}")
    lines += ["", "[renewalparams]", "authenticator = standalone"]
    if deploy_hook:
        lines.append(f"renew_hook = {deploy_hook}")
    path = config_dir / f"{name}.conf"
    _write(path, "\n".join(lines) + "\n")
    return path


def storage_interruption(root: Path, name: str = "example.com") -> Path:
    """v1 is complete and live; v2 was written only partially.

    This is the storage/write interruption case: archive holds a newer
    candidate, but no complete v2 lineage exists and live never moved.
    """
    _version_tree(root, name, 1)
    _version_without(
        root, name, 2, omitted="privkey", when=FIXED_TIME + datetime.timedelta(days=1)
    )
    return write_renewal_conf(root, name, deploy_hook="/usr/local/bin/reload-web")


def deploy_receipt_missing(root: Path, name: str = "example.com") -> Path:
    """v2 is complete and live, but there is no deploy-hook receipt anywhere."""
    _version_tree(root, name, 1)
    _version_tree(root, name, 2)
    return write_renewal_conf(root, name, deploy_hook="/usr/local/bin/reload-web")


def mixed_live_links(root: Path, name: str = "example.com") -> Path:
    """A crash mid-switch leaves some live links on v1 and some on v2."""
    _version_tree(root, name, 1)
    _version_tree(root, name, 2, write_live=False)
    live = root / "live" / name
    archive = root / "archive" / name
    for kind in ("chain", "fullchain"):
        link = live / f"{kind}.pem"
        link.unlink()
        os.symlink(os.path.relpath(archive / f"{kind}2.pem", live), link)
    return write_renewal_conf(root, name, deploy_hook="/usr/local/bin/reload-web")


def write_certbot_log(root: Path, entry: str) -> Path:
    logs = root / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    path = logs / "letsencrypt.log"
    _write(path, entry)
    return path


def write_receipt(root: Path, content: str) -> Path:
    path = root / "receipts" / "deploy.receipt"
    _write(path, content)
    return path


def reset(root: Path) -> None:
    """Remove a fixture tree (fixtures are always disposable)."""
    if root.exists():
        shutil.rmtree(root)
