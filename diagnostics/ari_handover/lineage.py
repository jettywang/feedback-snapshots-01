"""Build and manipulate disposable Certbot lineages for the diagnostic."""
from __future__ import annotations

import copy
import dataclasses
import datetime
import os
import re
import shutil
import tempfile
from typing import Optional

import configobj
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from certbot import configuration
from certbot._internal import constants
from certbot._internal import storage

UTC = datetime.timezone.utc
KINDS = storage.ALL_FOUR


@dataclasses.dataclass(frozen=True)
class CertSpec:
    """Everything needed to mint a deterministic fake-CA certificate."""

    label: str
    version: int
    serial: int
    akid: bytes
    not_before: datetime.datetime
    not_after: datetime.datetime
    san: str = "handover.example.test"

    def cert_key(self) -> str:
        """Return the ARI path component Certbot derives from this cert."""
        from acme.client import _renewal_info_path_component
        return _renewal_info_path_component(self.to_x509())

    def to_x509(self) -> x509.Certificate:
        # Ed25519 signing is deterministic, so repeated runs produce the same
        # fingerprint for the same spec. That makes the report reproducible.
        key = ed25519.Ed25519PrivateKey.from_private_bytes(
            self.serial.to_bytes(32, "big"))
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, self.san),
            ]))
            .issuer_name(x509.Name([
                x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Fake Handover CA"),
            ]))
            .public_key(key.public_key())
            .serial_number(self.serial)
            .not_valid_before(self.not_before.astimezone(UTC).replace(tzinfo=None))
            .not_valid_after(self.not_after.astimezone(UTC).replace(tzinfo=None))
            .add_extension(
                x509.AuthorityKeyIdentifier(self.akid, None, None), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(self.san)]), critical=False)
            .sign(key, None)
        )
        return cert

    def pem(self) -> bytes:
        return self.to_x509().public_bytes(serialization.Encoding.PEM)

    def fingerprint(self) -> str:
        return self.to_x509().fingerprint(hashes.SHA256()).hex()

@dataclasses.dataclass(frozen=True)
class TimelineEvent:
    """A replayable pointer or evidence operation."""

    at: datetime.datetime
    action: str
    detail: str = ""


@dataclasses.dataclass
class Observable:
    """What Certbot can actually see at one point in the timeline."""

    at: datetime.datetime
    live_target: Optional[str]
    live_version: Optional[int]
    live_fingerprint: Optional[str]
    latest_common_version: Optional[int]
    latest_common_fingerprint: Optional[str]
    live_read_error: str
    unreadable: list[str]
    cache_cert_id: str = ""
    cache_retry_after: str = ""

    @property
    def live_cert_id(self) -> str:
        if self.live_fingerprint:
            return f"v{self.live_version}@{self.live_fingerprint[:16]}"
        return "unreadable"

    @property
    def decision_cert_id(self) -> str:
        if self.latest_common_fingerprint:
            return f"v{self.latest_common_version}@{self.latest_common_fingerprint[:16]}"
        return "unreadable"


class LineageHarness:
    """A temporary Certbot config dir with one lineage and scripted versions."""

    def __init__(self, root: Optional[str] = None) -> None:
        self._owned = root is None
        self.root = root or tempfile.mkdtemp(prefix="certbot-ari-diag-")
        self.config_dir = os.path.join(self.root, "config")
        self.work_dir = os.path.join(self.root, "work")
        self.logs_dir = os.path.join(self.root, "logs")
        os.makedirs(self.config_dir, exist_ok=True)
        self.lineage_name = "handover.example.test"
        self.config = self._make_config()
        self.archive_dir = os.path.join(
            self.config_dir, constants.ARCHIVE_DIR, self.lineage_name)
        self.live_dir = os.path.join(
            self.config_dir, constants.LIVE_DIR, self.lineage_name)
        self.conf_dir = os.path.join(self.config_dir, constants.RENEWAL_CONFIGS_DIR)
        for directory in (self.archive_dir, self.live_dir, self.conf_dir):
            os.makedirs(directory, exist_ok=True)
        self.configfile_path = os.path.join(self.conf_dir, self.lineage_name + ".conf")
        self.events: list[TimelineEvent] = []
        self._specs: dict[int, CertSpec] = {}

    def close(self) -> None:
        if self._owned:
            shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> "LineageHarness":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _make_config(self) -> configuration.NamespaceConfig:
        values = copy.deepcopy(constants.CLI_DEFAULTS)
        values.update({
            "config_dir": self.config_dir,
            "work_dir": self.work_dir,
            "logs_dir": self.logs_dir,
            "server": "https://fake-ca.invalid/acme/directory",
            "authenticator": "standalone",
            "installer": None,
            "key_type": "ecdsa",
            "autorenew": True,
            "no_verify_ssl": False,
            "user_agent": None,
            "dry_run": False,
            "renew_by_default": False,
            "certname": self.lineage_name,
        })
        cfg = configuration.NamespaceConfig(_Namespace(values))
        cfg.set_argument_sources({})
        return cfg

    def install_versions(self, specs: list[CertSpec]) -> None:
        """Create archive files and the renewal conf (before any live links)."""
        for spec in specs:
            self._specs[spec.version] = spec
            for kind in KINDS:
                path = os.path.join(self.archive_dir, f"{kind}{spec.version}.pem")
                with open(path, "wb") as f:
                    if kind in ("cert", "fullchain"):
                        f.write(spec.pem())
                    elif kind == "chain":
                        f.write(b"")  # fake CA: no intermediate certificate
                    else:
                        f.write(b"FAKE-PRIVATE-KEY")
        target = {
            kind: os.path.join(self.live_dir, f"{kind}.pem") for kind in KINDS
        }
        storage.create_renewal_config_file(
            self.configfile_path, self.archive_dir, target, self.config)
        conf = configobj.ConfigObj(self.configfile_path, encoding="utf-8")
        conf["renewalparams"]["server"] = "https://fake-ca.invalid/acme/directory"
        conf["renewalparams"]["authenticator"] = "standalone"
        conf.write()

    def spec(self, version: int) -> CertSpec:
        return self._specs[version]

    def append_version(self, spec: CertSpec, prior_version: int,
                       at: Optional[datetime.datetime] = None) -> int:
        """Write a successor through Certbot's own archive writer (no link move)."""
        version = self.reload().save_successor(
            prior_version, spec.pem(), b"FAKE-PRIVATE-KEY", b"", self.config)
        spec = dataclasses.replace(spec, version=version)
        for kind in KINDS:
            path = os.path.join(self.archive_dir, f"{kind}{version}.pem")
            if kind in ("cert", "fullchain"):
                with open(path, "wb") as f:
                    f.write(spec.pem())
            elif kind == "chain":
                with open(path, "wb") as f:
                    f.write(b"")
        self._specs[version] = spec
        self.log("archive-write", f"archive v{version}", at)
        return version

    def install_default_lifetime_cert(self, prior_version: int,
                                      at: Optional[datetime.datetime] = None) -> int:
        """Install a 90-day cert whose default renewal date is not Dec 15."""
        version = self.next_version()
        spec = CertSpec(
            label=f"v{version}-default-lifetime",
            version=version,
            serial=4000 + version,
            akid=b"DFLT",
            not_before=datetime.datetime(2026, 11, 10, 0, 0, 0, tzinfo=UTC),
            not_after=datetime.datetime(2027, 2, 8, 0, 0, 0, tzinfo=UTC),
        )
        return self.append_version(spec, prior_version=prior_version, at=at)

    def next_version(self) -> int:
        return max(self._specs) + 1 if self._specs else 1

    def remove_version(self, version: int) -> None:
        """Delete one complete archive version (cert/privkey/chain/fullchain)."""
        for kind in KINDS:
            path = os.path.join(self.archive_dir, f"{kind}{version}.pem")
            if os.path.exists(path):
                os.unlink(path)
        self._specs.pop(version, None)
        self.log("archive-remove", f"removed v{version}")

    def set_ari_retry_after(self, value: str, owner: str = "") -> None:
        """Set Certbot's cache field plus an optional diagnostic owner label.

        ``ari_cert_id`` is a diagnostic-only sidecar: production Certbot never
        reads or writes it, but it lets the report show which certificate
        populated the cache.
        """
        conf = configobj.ConfigObj(self.configfile_path, encoding="utf-8")
        section = conf.get("acme_renewal_info", {})
        section.pop("ari_retry_after", None)
        section.pop("ari_cert_id", None)
        if value:
            section["ari_retry_after"] = value
        if owner:
            section["ari_cert_id"] = owner
        conf["acme_renewal_info"] = section
        conf.write()

    def set_renew_before_expiry(self, interval: Optional[str]) -> None:
        conf = configobj.ConfigObj(self.configfile_path, encoding="utf-8")
        if interval is None:
            if "renew_before_expiry" in conf:
                del conf["renew_before_expiry"]
        else:
            conf["renew_before_expiry"] = interval
        conf.write()

    def point_live(self, version: int, at: datetime.datetime,
                   action: str = "point-live") -> None:
        for kind in KINDS:
            link = os.path.join(self.live_dir, f"{kind}.pem")
            if os.path.lexists(link):
                os.unlink(link)
            os.symlink(os.path.join("..", "..", "archive", self.lineage_name,
                                    f"{kind}{version}.pem"), link)
        self.log(action, f"live -> v{version}", at)

    def switch_live(self, version: int, at: datetime.datetime) -> None:
        """Switch only via Certbot's own link updater."""
        self.reload().update_all_links_to(version)
        self.log("switch-live", f"live -> v{version}", at)

    def hide_live_cert(self, at: datetime.datetime) -> None:
        """Simulate a handover gap: the live cert link is temporarily absent."""
        link = os.path.join(self.live_dir, "cert.pem")
        if os.path.lexists(link):
            os.unlink(link)
        self.log("live-unreadable", "removed live/cert.pem symlink", at)

    def restore_live_cert(self, version: int, at: datetime.datetime) -> None:
        link = os.path.join(self.live_dir, "cert.pem")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(os.path.join("..", "..", "archive", self.lineage_name,
                                f"cert{version}.pem"), link)
        self.log("live-restored", f"live cert -> v{version}", at)

    def reload(self) -> storage.RenewableCert:
        return storage.RenewableCert(self.configfile_path, self.config)

    def log(self, action: str, detail: str = "",
            at: Optional[datetime.datetime] = None) -> None:
        self.events.append(TimelineEvent(
            at=at or datetime.datetime.now(UTC), action=action, detail=detail))

    def read_observable(self, at: datetime.datetime) -> Observable:
        """Read live and latest-archive evidence without mutating the lineage."""
        unreadable: list[str] = []
        live_target = None
        live_version = None
        live_fp = None
        live_error = ""
        lcv = None
        lcv_fp = None

        live_link = os.path.join(self.live_dir, "cert.pem")
        try:
            if not os.path.lexists(live_link):
                raise FileNotFoundError("live/cert.pem symlink is absent")
            live_target = storage.get_link_target(live_link)
            match = re.match(r"^cert([0-9]+)\.pem$", os.path.basename(live_target))
            live_version = int(match.group(1)) if match else None
            if not os.path.exists(live_target):
                raise FileNotFoundError(f"live target missing: {live_target}")
            live_fp = fingerprint_file(live_target)
        except Exception as exc:
            live_error = f"{type(exc).__name__}: {exc}"
            unreadable.append("live/cert.pem")

        try:
            # Scan archive directly so evidence remains available even when
            # the live symlink is temporarily missing and RenewableCert
            # refuses to instantiate.
            versions = []
            for kind in KINDS:
                versions.append(_available(self.archive_dir, kind))
            lcv = max(n for n in versions[0] if all(n in v for v in versions[1:]))
            lcv_fp = fingerprint_file(os.path.join(self.archive_dir, f"cert{lcv}.pem"))
        except Exception as exc:
            unreadable.append(f"latest-common-version: {type(exc).__name__}: {exc}")

        cache = _read_cache(self.configfile_path)
        return Observable(
            at=at,
            live_target=live_target,
            live_version=live_version,
            live_fingerprint=live_fp,
            latest_common_version=lcv,
            latest_common_fingerprint=lcv_fp,
            live_read_error=live_error,
            unreadable=unreadable,
            cache_cert_id=cache.get("ari_cert_id", ""),
            cache_retry_after=cache.get("ari_retry_after", ""),
        )


def _read_cache(configfile_path: str) -> dict:
    try:
        conf = configobj.ConfigObj(configfile_path, encoding="utf-8")
    except Exception:
        return {}
    section = conf.get("acme_renewal_info", {})
    return {k: str(v) for k, v in section.items()}


def _available(directory: str, kind: str) -> list[int]:
    pattern = re.compile(rf"^{kind}([0-9]+)\.pem$")
    found = []
    for name in os.listdir(directory):
        match = pattern.match(name)
        if match:
            found.append(int(match.group(1)))
    return sorted(found)


def fingerprint_file(path: str) -> str:
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.fingerprint(hashes.SHA256()).hex()


class _Namespace:
    """Minimal argparse.Namespace lookalike for NamespaceConfig."""

    def __init__(self, values: dict) -> None:
        self.__dict__.update(values)
