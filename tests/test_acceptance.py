"""Acceptance tests for separating three independent wheel verdicts.

A release pipeline that consumes the same wheel materials has to record three
different judgments separately:

1. the verdict of an external signature service about a signature attachment
   (``RECORD.jws`` / ``RECORD.p7s``),
2. the origin/integrity check of the wheel's own ``RECORD`` against the
   archived contents,
3. the contents actually allowed onto disk after installation (a generated
   script or deployment metadata legitimately makes the installed ``RECORD``
   differ from the one shipped in the wheel).

Every wheel used here is built locally in a ``tmp_path`` directory, the
signature verifier only returns preset verdicts, and nothing outside the test
directories is touched.
"""

import base64
import csv
import hashlib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from installer import install
from installer.destinations import SchemeDictionaryDestination
from installer.records import parse_record_file
from installer.sources import WheelFile
from installer.utils import SCHEME_NAMES, parse_metadata_file

SIGNATURE_FILES = ("RECORD.jws", "RECORD.p7s")


# --------------------------------------------------------------------------------------
# Local, self-contained wheel construction (all writes stay inside tmp_path)
# --------------------------------------------------------------------------------------
def _record_row(path: str, data: bytes) -> tuple[str, str, str]:
    digest = (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return path, f"sha256={digest}", str(len(data))


def build_minimal_wheel(
    directory: Path,
    name: str,
    *,
    with_entry_point: bool = False,
    with_signature: bool = False,
) -> Path:
    """Build a small valid wheel and return its path.

    The generated ``RECORD`` hashes every archived file, so the wheel passes
    both entries-only and full content validation. Signature attachments are
    deliberately *not* listed in ``RECORD``, as required by the wheel spec.
    """
    version = "1.0.0"
    dist_info = f"{name}-{version}.dist-info"
    package_files = {
        f"{name}/__init__.py": f"VALUE = {name!r}\n".encode(),
        f"{dist_info}/WHEEL": (
            b"Wheel-Version: 1.0\n"
            b"Generator: acceptance-tests\n"
            b"Root-Is-Purelib: true\n"
            b"Tag: py3-none-any\n"
        ),
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        ).encode(),
        f"{dist_info}/top_level.txt": f"{name}\n".encode(),
    }
    if with_entry_point:
        package_files[f"{dist_info}/entry_points.txt"] = (
            f"[console_scripts]\n{name}-cli = {name}:main\n"
        ).encode()

    rows = [_record_row(path, data) for path, data in sorted(package_files.items())]
    record_text = "".join(",".join(row) + "\n" for row in rows)
    # RECORD lists itself with an empty hash and size.
    record_text += f"{dist_info}/RECORD,,\n"
    package_files[f"{dist_info}/RECORD"] = record_text.encode()

    wheel_path = directory / f"{name}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel_path, "w") as archive:
        for path, data in sorted(package_files.items()):
            archive.writestr(path, data)
        if with_signature:
            # A signature attachment never appears in RECORD; its presence alone
            # must not be treated as an approved signature.
            archive.writestr(
                f"{dist_info}/RECORD.jws",
                b'{"protected":"eyJhbGciOiJSUzI1NiJ9","signature":"cHJlc2V0"}',
            )
    return wheel_path


def corrupt_record_hash(wheel_path: Path, target_member: str) -> None:
    """Rewrite one RECORD row in the wheel with a wrong digest.

    The malformed manifest keeps the correct file *names* (so entries-only
    validation passes) but no longer matches the archived contents.
    """
    files: dict[str, bytes] = {}
    with zipfile.ZipFile(wheel_path) as archive:
        record_name = next(
            name for name in archive.namelist() if name.endswith(".dist-info/RECORD")
        )
        for member in archive.namelist():
            files[member] = archive.read(member)

    reader = csv.reader(
        files[record_name].decode("utf-8").splitlines(),
        delimiter=",",
        quotechar='"',
        lineterminator="\n",
    )
    lines = []
    for row in reader:
        if row[0] == target_member:
            bogus = (
                base64.urlsafe_b64encode(b"not-the-archived-content")
                .decode("ascii")
                .rstrip("=")
            )
            row[1] = f"sha256={bogus}"
        lines.append(",".join(row))
    files[record_name] = ("\n".join(lines) + "\n").encode()

    with zipfile.ZipFile(wheel_path, "w") as archive:
        for member, data in files.items():
            archive.writestr(member, data)


# --------------------------------------------------------------------------------------
# Preset-only signature verifier (no network, no crypto, only canned verdicts)
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class SignatureVerdict:
    """The signature service's verdict, recorded independently of the files."""

    status: str
    reason: str = ""


@dataclass(frozen=True)
class _PresetSignatureVerifier:
    """Return a canned verdict per wheel name; never infer anything from files."""

    verdicts: dict[str, SignatureVerdict]

    def verify(self, wheel_path: Path, attachments: list[str]) -> SignatureVerdict:
        assert attachments, "the verifier is only consulted when an attachment exists"
        name = wheel_path.name
        if name not in self.verdicts:
            raise AssertionError(f"no preset verdict configured for {name}")
        return self.verdicts[name]


APPROVED = SignatureVerdict("approved")
REJECTED = SignatureVerdict("rejected", "signature service refused to approve")


# --------------------------------------------------------------------------------------
# Verdict containers: one judgment per concern
# --------------------------------------------------------------------------------------
@dataclass
class SignatureAssessment:
    has_attachment: bool
    attachments: list[str]
    verdict: SignatureVerdict | None


@dataclass
class IntegrityAssessment:
    entry_check_ok: bool
    content_check_ok: bool
    entry_error: str | None
    content_error: str | None

    @property
    def ok(self) -> bool:
        return self.entry_check_ok and self.content_check_ok


@dataclass
class InstallationAssessment:
    installed: bool
    upstream_record_text: str
    installed_record_text: str | None
    upstream_entries: set[tuple[str, str, str]]
    installed_entries: set[tuple[str, str, str]]
    generated_entries: set[str]
    disk_failures: list[str] = field(default_factory=list)

    @property
    def record_sets_match(self) -> bool:
        return self.upstream_entries == self.installed_entries


# --------------------------------------------------------------------------------------
# The acceptance entry point: three independent checks over one batch of materials
# --------------------------------------------------------------------------------------
def _assess_signature(
    wheel_path: Path, verifier: _PresetSignatureVerifier
) -> SignatureAssessment:
    with WheelFile.open(wheel_path) as source:
        attachments = [
            name for name in source.dist_info_filenames if name in SIGNATURE_FILES
        ]
    if not attachments:
        return SignatureAssessment(False, [], None)
    verdict = verifier.verify(wheel_path, attachments)
    return SignatureAssessment(True, sorted(attachments), verdict)


def _check_origin_integrity(wheel_path: Path) -> IntegrityAssessment:
    entry_error = None
    content_error = None
    with WheelFile.open(wheel_path) as source:
        try:
            source.validate_record(validate_contents=False)
            entry_ok = True
        except WheelFile.validation_error as exc:
            entry_ok = False
            entry_error = str(exc)

        try:
            source.validate_record(validate_contents=True)
            content_ok = True
        except WheelFile.validation_error as exc:
            content_ok = False
            content_error = str(exc)
    return IntegrityAssessment(entry_ok, content_ok, entry_error, content_error)


def _scheme_dict(install_root: Path) -> dict[str, str]:
    scheme_dict = {}
    for scheme in SCHEME_NAMES:
        scheme_path = install_root / scheme
        scheme_path.mkdir(parents=True, exist_ok=True)
        scheme_dict[scheme] = str(scheme_path)
    return scheme_dict


def _normalize_record_path(path: str) -> str:
    """Drop cross-scheme ``../`` prefixes used inside an installed RECORD."""
    while path.startswith("../"):
        path = path[3:]
    return path


def _root_scheme_for(wheel_path: Path) -> str:
    with WheelFile.open(wheel_path) as source:
        wheel_meta = parse_metadata_file(source.read_dist_info("WHEEL"))
    return "purelib" if wheel_meta["Root-Is-Purelib"] == "true" else "platlib"


def _resolve_installed_path(
    install_root: Path, root_scheme: str, raw_path: str
) -> Path:
    """Resolve an installed RECORD row to its location on disk.

    Rows in the root scheme are unprefixed; rows in another scheme carry a
    relative ``../<scheme>/`` prefix, as written by the destination.
    """
    if raw_path.startswith("../"):
        return install_root / _normalize_record_path(raw_path)
    return install_root / root_scheme / raw_path


def _record_entries_from_wheel(
    wheel_path: Path,
) -> tuple[set[tuple[str, str, str]], str]:
    with WheelFile.open(wheel_path) as source:
        text = source.read_dist_info("RECORD")
    return set(parse_record_file(text.splitlines())), text


def _verify_installed_digests(
    install_root: Path,
    root_scheme: str,
    installed_entries: set[tuple[str, str, str]],
) -> list[str]:
    """Re-hash every installed file that RECORD claims a digest for."""
    failures: list[str] = []
    for raw_path, hash_value, _size in installed_entries:
        if not hash_value:
            # The RECORD row describing RECORD itself intentionally has no hash.
            continue
        on_disk = _resolve_installed_path(install_root, root_scheme, raw_path)
        if not on_disk.is_file():
            failures.append(f"missing on disk: {raw_path}")
            continue
        digest = (
            base64.urlsafe_b64encode(hashlib.sha256(on_disk.read_bytes()).digest())
            .decode("ascii")
            .rstrip("=")
        )
        if hash_value != f"sha256={digest}":
            failures.append(f"digest mismatch on disk: {raw_path}")
    return failures


def _install_and_assess(wheel_path: Path, install_root: Path) -> InstallationAssessment:
    upstream_entries, upstream_text = _record_entries_from_wheel(wheel_path)
    root_scheme = _root_scheme_for(wheel_path)
    scheme_dict = _scheme_dict(install_root)
    destination = SchemeDictionaryDestination(scheme_dict, "/usr/bin/python", "posix")

    with WheelFile.open(wheel_path) as source:
        # No extra deployment metadata is requested; any extra installed entry
        # therefore comes from ordinary installer generation (entry scripts).
        install(source, destination, additional_metadata={})

    record_path = next(install_root.rglob("RECORD"))
    installed_text = record_path.read_text(encoding="utf-8")
    installed_entries = set(parse_record_file(installed_text.splitlines()))

    upstream_paths = {row[0] for row in upstream_entries}
    generated = {
        _normalize_record_path(row[0])
        for row in installed_entries
        if _normalize_record_path(row[0]) not in upstream_paths
    }
    disk_failures = _verify_installed_digests(
        install_root, root_scheme, installed_entries
    )
    return InstallationAssessment(
        installed=True,
        upstream_record_text=upstream_text,
        installed_record_text=installed_text,
        upstream_entries=upstream_entries,
        installed_entries=installed_entries,
        generated_entries=generated,
        disk_failures=disk_failures,
    )


def run_acceptance(
    wheel_path: Path,
    verifier: _PresetSignatureVerifier,
    install_root: Path,
) -> tuple[SignatureAssessment, IntegrityAssessment, InstallationAssessment | None]:
    """Run the three checks and keep each verdict independent."""
    signature = _assess_signature(wheel_path, verifier)
    integrity = _check_origin_integrity(wheel_path)

    signature_approved = (
        signature.verdict is None or signature.verdict.status == "approved"
    )
    installation = None
    if signature_approved and integrity.ok:
        installation = _install_and_assess(wheel_path, install_root)
    return signature, integrity, installation


# --------------------------------------------------------------------------------------
# Group A: identical signature-attachment state, different service verdicts
# --------------------------------------------------------------------------------------
class TestSignatureVerdictIsIndependent:
    def test_attachment_presence_alone_does_not_approve(self, tmp_path):
        wheels_dir = tmp_path / "wheels"
        wheels_dir.mkdir()
        rejected_wheel = build_minimal_wheel(
            wheels_dir, "sigrejected", with_signature=True
        )
        approved_wheel = build_minimal_wheel(
            wheels_dir, "sigapproved", with_signature=True
        )

        verifier = _PresetSignatureVerifier(
            {
                rejected_wheel.name: REJECTED,
                approved_wheel.name: APPROVED,
            }
        )

        rejected_sig, rejected_integrity, rejected_install = run_acceptance(
            rejected_wheel, verifier, tmp_path / "root-rejected"
        )
        approved_sig, approved_integrity, approved_install = run_acceptance(
            approved_wheel, verifier, tmp_path / "root-approved"
        )

        # The two materials expose the exact same attachment state.
        assert rejected_sig.has_attachment is True
        assert approved_sig.has_attachment is True
        assert rejected_sig.attachments == approved_sig.attachments == ["RECORD.jws"]

        # The external judgment is the only thing that differs, and it is
        # recorded separately from origin integrity (both wheels are intact).
        assert rejected_sig.verdict == REJECTED
        assert approved_sig.verdict == APPROVED
        assert rejected_integrity.ok is True
        assert approved_integrity.ok is True

        # A presence-only implementation would install the rejected wheel too.
        assert rejected_install is None
        assert not (tmp_path / "root-rejected").exists()
        assert approved_install is not None
        assert approved_install.installed is True
        assert approved_install.disk_failures == []


# --------------------------------------------------------------------------------------
# Group B: intact release RECORD, installation legitimately adds a generated item
# --------------------------------------------------------------------------------------
class TestInstalledRecordMayDifferFromReleaseRecord:
    def test_plain_wheel_records_match_exactly(self, tmp_path):
        (tmp_path / "wheels").mkdir()
        wheel_path = build_minimal_wheel(tmp_path / "wheels", "plainpkg")
        verifier = _PresetSignatureVerifier({})

        signature, integrity, installation = run_acceptance(
            wheel_path, verifier, tmp_path / "root"
        )

        assert signature.has_attachment is False
        assert signature.verdict is None
        assert integrity.ok is True
        assert installation is not None
        assert installation.generated_entries == set()
        assert installation.record_sets_match is True
        assert installation.disk_failures == []

    def test_generated_script_makes_records_differ_without_integrity_failure(
        self, tmp_path
    ):
        (tmp_path / "wheels").mkdir()
        wheel_path = build_minimal_wheel(
            tmp_path / "wheels", "scriptpkg", with_entry_point=True
        )
        verifier = _PresetSignatureVerifier({})

        signature, integrity, installation = run_acceptance(
            wheel_path, verifier, tmp_path / "root"
        )

        assert integrity.ok is True
        assert signature.verdict is None
        assert installation is not None

        # An equality-only comparison between the two RECORD files must fail:
        # installation generated one entry-point script not present upstream.
        assert installation.record_sets_match is False
        assert installation.upstream_record_text != installation.installed_record_text
        assert installation.generated_entries == {"scripts/scriptpkg-cli"}

        # ...but the difference is an allowed generated item, and every file
        # the installed RECORD describes still verifies against its digest.
        script_on_disk = tmp_path / "root" / "scripts" / "scriptpkg-cli"
        assert script_on_disk.is_file()
        assert installation.disk_failures == []

        # Every shipped entry is still present; the installed set is a
        # superset limited to the one generated script.
        installed_paths = {
            _normalize_record_path(row[0]) for row in installation.installed_entries
        }
        assert {row[0] for row in installation.upstream_entries} <= installed_paths
        assert installed_paths - {row[0] for row in installation.upstream_entries} == {
            "scripts/scriptpkg-cli"
        }


# --------------------------------------------------------------------------------------
# Group C: a synthetic manifest that must be rejected on content integrity
# --------------------------------------------------------------------------------------
class TestSyntheticManifestIntegrityRejection:
    def test_wrong_digest_blocks_installation_even_when_signature_approved(
        self, tmp_path
    ):
        (tmp_path / "wheels").mkdir()
        wheel_path = build_minimal_wheel(
            tmp_path / "wheels", "tamperedpkg", with_signature=True
        )
        corrupt_record_hash(wheel_path, "tamperedpkg/__init__.py")

        verifier = _PresetSignatureVerifier({wheel_path.name: APPROVED})
        install_root = tmp_path / "root"

        signature, integrity, installation = run_acceptance(
            wheel_path, verifier, install_root
        )

        # The signature service still says "approved" for the attachment...
        assert signature.has_attachment is True
        assert signature.verdict == APPROVED

        # ...while origin integrity independently rejects the synthetic manifest.
        assert integrity.entry_check_ok is True
        assert integrity.content_check_ok is False
        assert "didn't match RECORD" in (integrity.content_error or "")

        # No installation happens and nothing is written outside the test dirs.
        assert installation is None
        assert not install_root.exists()
