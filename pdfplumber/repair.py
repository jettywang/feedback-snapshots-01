import hashlib
import logging
import pathlib
import shutil
import subprocess
from dataclasses import dataclass
from io import BufferedReader, BytesIO
from typing import (
    Callable,
    List,
    Literal,
    Optional,
    Protocol,
    Union,
    runtime_checkable,
)

logger = logging.getLogger(__name__)

T_repair_setting = Literal["default", "prepress", "printer", "ebook", "screen"]
T_repair_status = Literal["approved", "denied", "failed"]

T_source = Union[str, pathlib.Path, BufferedReader, BytesIO]
T_approver = Callable[["RepairRequest"], bool]


class RepairError(Exception):
    """Raised when an approved repair attempt cannot complete."""

    def __init__(self, message_or_record: Union[str, "RepairRecord"]) -> None:
        if isinstance(message_or_record, RepairRecord):
            self.record = message_or_record
            super().__init__(message_or_record.summary())
        else:
            self.record = None
            super().__init__(message_or_record)


class RepairDenied(Exception):
    """Raised when a repair request is not approved for admission."""

    def __init__(self, record: "RepairRecord") -> None:
        self.record = record
        super().__init__(record.summary())


def source_digest(source: T_source) -> str:
    """Return a SHA-256 digest of the source's bytes.

    The source bytes are never modified: file-like sources are rewound
    before reading and restored to their original position afterwards.
    """
    if isinstance(source, (str, pathlib.Path)):
        with open(source, "rb") as f:
            data = f.read()
    else:
        position = source.tell()
        source.seek(0)
        data = source.read()
        source.seek(position)
    return hashlib.sha256(data).hexdigest()


def _read_source(source: T_source) -> bytes:
    if isinstance(source, (str, pathlib.Path)):
        with open(source, "rb") as f:
            return f.read()
    position = source.tell()
    source.seek(0)
    data = source.read()
    source.seek(position)
    if not isinstance(data, bytes):  # e.g. a text-mode file object
        raise TypeError("repair sources must be opened in binary mode")
    return data


def _source_name(source: T_source) -> Optional[str]:
    if isinstance(source, (str, pathlib.Path)):
        return str(pathlib.Path(source))
    return getattr(source, "name", None)


@dataclass(frozen=True)
class RepairRequest:
    """A visible application to repair a specific source document."""

    source_name: Optional[str]
    source_digest: str
    source_size: int
    reason: str
    repairer: str
    setting: Optional[T_repair_setting] = None

    def summary(self) -> str:
        target = self.source_name or f"sha256:{self.source_digest[:12]}..."
        return (
            f"Repair request for {target} "
            f"(sha256:{self.source_digest[:12]}..., {self.source_size} bytes), "
            f"reason: {self.reason}; repairer: {self.repairer}"
        )

    def to_dict(self) -> dict:
        return {
            "source_name": self.source_name,
            "source_digest": self.source_digest,
            "source_size": self.source_size,
            "reason": self.reason,
            "repairer": self.repairer,
            "setting": self.setting,
        }


@dataclass(frozen=True)
class RepairOutcome:
    """The visible result of a repair request, including partial results."""

    status: T_repair_status
    source_digest: str
    repaired_digest: Optional[str]
    repaired_size: Optional[int]
    available_information: str
    error: Optional[str] = None

    def summary(self) -> str:
        parts = [
            f"status: {self.status}",
            f"original sha256:{self.source_digest[:12]}...",
        ]
        if self.repaired_digest is not None:
            parts.append(
                f"repaired sha256:{self.repaired_digest[:12]}... "
                f"({self.repaired_size} bytes)"
            )
        parts.append(f"available information: {self.available_information}")
        if self.error:
            parts.append(f"error: {self.error}")
        return "; ".join(parts)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "source_digest": self.source_digest,
            "repaired_digest": self.repaired_digest,
            "repaired_size": self.repaired_size,
            "available_information": self.available_information,
            "error": self.error,
        }


@dataclass
class RepairRecord:
    """The full audit trail: the repair application and its actual result."""

    request: RepairRequest
    outcome: Optional[RepairOutcome] = None
    repaired_stream: Optional[BytesIO] = None

    @property
    def status(self) -> Optional[T_repair_status]:
        return self.outcome.status if self.outcome else None

    def summary(self) -> str:
        lines = [f"REQUEST: {self.request.summary()}"]
        if self.outcome is None:
            lines.append("OUTCOME: pending")
        else:
            lines.append(f"OUTCOME: {self.outcome.summary()}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "request": self.request.to_dict(),
            "outcome": self.outcome.to_dict() if self.outcome else None,
        }


@runtime_checkable
class Repairer(Protocol):
    """A repairer turns source bytes into a repaired byte stream."""

    name: str

    def repair(
        self,
        source: T_source,
        password: Optional[str] = None,
        setting: T_repair_setting = "default",
    ) -> BytesIO:
        ...


class GhostscriptRepairer:
    """Repair PDFs by shelling out to Ghostscript."""

    name = "ghostscript"

    def __init__(self, gs_path: Optional[Union[str, pathlib.Path]] = None) -> None:
        self.executable = (
            gs_path
            or shutil.which("gs")
            or shutil.which("gswin32c")
            or shutil.which("gswin64c")
        )

    def repair(
        self,
        source: T_source,
        password: Optional[str] = None,
        setting: T_repair_setting = "default",
    ) -> BytesIO:
        if self.executable is None:
            raise RepairError(
                "Cannot find Ghostscript, which is required for repairs.\n"
                "Visit https://www.ghostscript.com/ for installation instructions."
            )

        repair_args = [
            self.executable,
            "-sstdout=%stderr",
            "-o",
            "-",
            "-sDEVICE=pdfwrite",
            f"-dPDFSETTINGS=/{setting}",
        ]

        if password:
            repair_args += [f"-sPDFPassword={password}"]

        if isinstance(source, (str, pathlib.Path)):
            stdin = None
            repair_args += [str(pathlib.Path(source).absolute())]
        else:
            stdin = source
            repair_args += ["-"]

        proc = subprocess.Popen(
            repair_args,
            stdin=subprocess.PIPE if stdin else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        stdout, stderr = proc.communicate(_read_source(stdin) if stdin else None)

        if proc.returncode:
            raise RepairError(stderr.decode("utf-8"))

        return BytesIO(stdout)


class RecordingRepairer:
    """Wrap another repairer, recording every application and its result."""

    def __init__(
        self,
        repairer: Repairer,
        approver: Optional[T_approver] = None,
    ) -> None:
        self.repairer = repairer
        self.approver = approver
        self.records: List[RepairRecord] = []

    @property
    def name(self) -> str:
        return getattr(self.repairer, "name", type(self.repairer).__name__)

    def repair(
        self,
        source: T_source,
        password: Optional[str] = None,
        setting: T_repair_setting = "default",
    ) -> BytesIO:
        return self.repairer.repair(source, password=password, setting=setting)

    @property
    def last_record(self) -> Optional[RepairRecord]:
        return self.records[-1] if self.records else None

    def request_repair(
        self,
        source: T_source,
        reason: str = "unspecified",
        password: Optional[str] = None,
        setting: T_repair_setting = "default",
    ) -> RepairRecord:
        """Submit a repair application and record the actual processing result."""
        data = _read_source(source)
        request = RepairRequest(
            source_name=_source_name(source),
            source_digest=hashlib.sha256(data).hexdigest(),
            source_size=len(data),
            reason=reason,
            repairer=getattr(self.repairer, "name", type(self.repairer).__name__),
            setting=setting,
        )
        record = RepairRecord(request=request)
        self.records.append(record)
        logger.info(request.summary())

        try:
            approved = bool(self.approver(request)) if self.approver else False
        except Exception as e:
            logger.warning("Repair approver raised %s; denying admission.", e)
            approved = False
        if not approved:
            record.outcome = RepairOutcome(
                status="denied",
                source_digest=request.source_digest,
                repaired_digest=None,
                repaired_size=None,
                available_information=(
                    "Only the original, unmodified document is available; "
                    "no repair was admitted."
                ),
            )
            logger.warning(record.summary())
            return record

        try:
            repaired = self.repairer.repair(
                source, password=password, setting=setting
            )
        except Exception as e:
            record.outcome = RepairOutcome(
                status="failed",
                source_digest=request.source_digest,
                repaired_digest=None,
                repaired_size=None,
                available_information=(
                    "The original document remains available and unchanged "
                    f"(sha256:{request.source_digest[:12]}...). No repaired "
                    "document was produced, so its pages and text cannot be "
                    "supplied from a repair."
                ),
                error=f"{type(e).__name__}: {e}",
            )
            logger.error(record.summary())
            return record

        repaired_bytes = repaired.getvalue()
        record.repaired_stream = repaired
        record.outcome = RepairOutcome(
            status="approved",
            source_digest=request.source_digest,
            repaired_digest=hashlib.sha256(repaired_bytes).hexdigest(),
            repaired_size=len(repaired_bytes),
            available_information=(
                "A repaired copy is available as a separate stream; the "
                "original document is untouched."
            ),
        )
        logger.info(record.summary())
        return record


def _repair(
    path_or_fp: T_source,
    password: Optional[str] = None,
    gs_path: Optional[Union[str, pathlib.Path]] = None,
    setting: T_repair_setting = "default",
) -> BytesIO:
    """Backward-compatible Ghostscript repair entry point."""
    return GhostscriptRepairer(gs_path).repair(
        path_or_fp, password=password, setting=setting
    )


def repair(
    path_or_fp: T_source,
    outfile: Optional[Union[str, pathlib.Path]] = None,
    password: Optional[str] = None,
    gs_path: Optional[Union[str, pathlib.Path]] = None,
    setting: T_repair_setting = "default",
) -> Optional[BytesIO]:
    repaired = _repair(path_or_fp, password, gs_path=gs_path, setting=setting)
    if outfile:
        with open(outfile, "wb") as f:
            f.write(repaired.read())
        return None
    else:
        return repaired
