"""Instrument the real pip install boundary.

The production chain reaches ``pipenv.utils.pip.pip_install_deps`` which builds
the exact pip argv as ``[project_python(project), <runnable-pip>, "install", ...,
"-r", <requirements-file>]`` and calls
``pipenv.utils.processes.subprocess_run(..., block=False, env=pip_config)``.

We replace the ``subprocess_run`` binding inside ``pipenv.utils.pip`` with a
recording fake.  The fake never executes pip: it snapshots the interpreter
(argv[0]), the generated requirements file (the dependency source actually
handed to install), the pip-facing env, and returns a scripted process result
(success or a partial failure with receipt files).  The real lock parsing,
requirement rendering, marker filtering and batch orchestration all run
unchanged above this seam.
"""

from __future__ import annotations

import json
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from pipenv.utils import pip as pip_utils

from .ledger import Ledger

_REQ_LINE_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*(?P<version>[^\s#;]+)"
)
_HASH_RE = re.compile(r"--hash=(\S+)")


class FakePipProcess:
    """Minimal Popen/CompletedProcess stand-in consumed by ``_cleanup_procs``."""

    def __init__(self, *, returncode: int, stdout_text: str, stderr_text: str):
        self.returncode = returncode
        self._stdout = stdout_text
        self._stderr = stderr_text
        self.stdout = _LineReader(stdout_text)
        self.stderr = _LineReader(stderr_text)
        self.deps: list[Any] = []

    def communicate(self) -> tuple[str, str]:
        return self._stdout, self._stderr


class _LineReader:
    def __init__(self, text: str):
        self._lines = text.splitlines(keepends=True)
        self._index = 0

    def readline(self) -> str:
        if self._index >= len(self._lines):
            return ""
        line = self._lines[self._index]
        self._index += 1
        return line


def parse_requirements_text(text: str) -> list[dict[str, Any]]:
    packages: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _REQ_LINE_RE.match(line)
        if not match:
            continue
        hashes = _HASH_RE.findall(line)
        packages.append(
            {
                "name": match.group("name"),
                "version": match.group("version"),
                "hashes": hashes,
                "pip_line": line,
            }
        )
    return packages


class InstallBoundaryRecorder:
    """Callable replacement for ``pipenv.utils.pip.subprocess_run``."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        order: str,
        scenario: str,
        case_id: str,
        outcome: str = "success",
        partial_completed: int = 1,
    ):
        self.ledger = ledger
        self.order = order
        self.scenario = scenario
        self.case_id = case_id
        self.outcome = outcome
        self.partial_completed = partial_completed
        self.project: Any = None
        self.calls: list[dict[str, Any]] = []

    # -- helpers ---------------------------------------------------------

    def _emit(self, phase: str, data: dict[str, Any]) -> dict[str, Any]:
        return self.ledger.event(
            order=self.order,
            scenario=self.scenario,
            case_id=self.case_id,
            phase=phase,
            data=data,
        )

    def _live_locator_snapshot(self) -> dict[str, Any]:
        if self.project is None:
            return {}
        try:
            location = str(self.project.venv_locator.location)
        except Exception as exc:  # noqa: BLE001
            location = f"<error: {type(exc).__name__}: {exc}>"
        try:
            python_path = str(self.project.venv_locator._which("python"))
        except Exception as exc:  # noqa: BLE001
            python_path = f"<error: {type(exc).__name__}: {exc}>"
        try:
            lock_sha = __import__("hashlib").sha256(
                Path(self.project.lockfile.location).read_bytes()
            ).hexdigest()
            lock_location = str(self.project.lockfile.location)
        except Exception as exc:  # noqa: BLE001
            lock_sha = f"<error: {type(exc).__name__}>"
            lock_location = None
        return {
            "locator_location_now": location,
            "locator_python_now": python_path,
            "lock_location_now": lock_location,
            "lock_sha256_now": lock_sha,
            "pip_python_path_env": __import__("os").environ.get("PIP_PYTHON_PATH"),
        }

    def _write_receipts(
        self, interpreter: str, completed: list[dict[str, Any]]
    ) -> list[str]:
        receipts: list[str] = []
        try:
            venv_root = Path(interpreter).resolve().parent.parent
            receipt_dir = venv_root / "diag-receipts"
            receipt_dir.mkdir(parents=True, exist_ok=True)
            for pkg in completed:
                receipt = receipt_dir / f"{pkg['name']}.receipt"
                receipt.write_text(
                    json.dumps(
                        {
                            "package": pkg["name"],
                            "version": pkg["version"],
                            "hashes": pkg["hashes"],
                            "simulated": True,
                            "note": "ci-sync-trace fake installer receipt; no real install",
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                receipts.append(str(receipt))
        except Exception as exc:  # noqa: BLE001 — receipt writing is best-effort evidence
            receipts.append(f"<receipt-error: {type(exc).__name__}: {exc}>")
        return receipts

    # -- the replacement subprocess_run ----------------------------------

    def __call__(self, args: list[Any], **kwargs: Any) -> FakePipProcess:
        argv = [str(a) for a in args]
        interpreter = argv[0] if argv else None

        # Phase II evidence: what the locator says at the last moment before
        # the install call, versus the interpreter argv the call actually uses.
        pre_data = {
            "pip_argv0_interpreter": interpreter,
            "subprocess_block": kwargs.get("block", True),
            **self._live_locator_snapshot(),
        }
        self._emit("pre_install", pre_data)

        req_path: str | None = None
        if "-r" in argv:
            idx = argv.index("-r")
            if idx + 1 < len(argv):
                req_path = argv[idx + 1]
        req_text = Path(req_path).read_text(encoding="utf-8") if req_path else ""
        deps = parse_requirements_text(req_text)
        req_sha = __import__("hashlib").sha256(req_text.encode("utf-8")).hexdigest()

        pip_env = kwargs.get("env") or {}
        install_env_subset = {
            key: str(pip_env[key])
            for key in (
                "PIP_INDEX_URL",
                "PIP_EXTRA_INDEX_URL",
                "PIP_CONFIG_FILE",
                "PIP_CACHE_DIR",
                "PIP_SRC",
                "PIP_USER",
                "NETRC",
                "PATH",
            )
            if key in pip_env and pip_env[key] is not None
        }

        call_record = {
            "argv": argv,
            "interpreter": interpreter,
            "pip_runnable": argv[1] if len(argv) > 1 else None,
            "install_args": argv[2:],
            "requirements_file": req_path,
            "requirements_sha256": req_sha,
            "requirements_lines": [d["pip_line"] for d in deps],
            "dependency_source_packages": deps,
            "package_count": len(deps),
            "material": any(d["name"] in {"diag-kit", "diag-utils", "diag-core"} for d in deps),
            "install_env": install_env_subset,
            "source_index_url": install_env_subset.get("PIP_INDEX_URL"),
        }
        self._emit("install_call", call_record)
        self.calls.append(call_record)

        # An empty requirements file is a pip no-op (pipenv's file-grouping
        # can emit a second, empty ``-reqs.txt`` invocation alongside the
        # hashed file).  Script it as success regardless of the scenario so a
        # partial-injection verdict is driven by the material lock call.
        if not deps:
            result_data = {
                "returncode": 0,
                "outcome": "empty-requirements-noop",
                "completed_packages": [],
                "receipts": [],
                "failed_at": None,
                "stdout_tail": f"Requirements file {req_path} is empty; pip install is a no-op.\n",
                "stderr_tail": "",
            }
            self._emit("install_result", result_data)
            return FakePipProcess(
                returncode=0,
                stdout_text=result_data["stdout_tail"],
                stderr_text="",
            )

        # Script the install outcome for the material dependency call.
        if self.outcome == "success":
            completed = deps
            receipts = self._write_receipts(interpreter or "", completed)
            installed_list = " ".join(
                f"{d['name']}-{d['version'].lstrip('=')}" for d in deps
            )
            stdout = (
                f"Processing {req_path}\n"
                f"Installing collected packages: {', '.join(d['name'] for d in deps)}\n"
                f"Successfully installed {installed_list}\n"
            )
            stderr = ""
            returncode = 0
            failed_at = None
        else:
            cutoff = max(0, min(self.partial_completed, len(deps)))
            completed = deps[:cutoff]
            remaining = deps[cutoff:]
            receipts = self._write_receipts(interpreter or "", completed)
            completed_names = [d["name"] for d in completed]
            remaining_names = [d["name"] for d in remaining]
            stdout = (
                f"Processing {req_path}\n"
                + "".join(
                    f"Installing collected packages: {name}\n" for name in completed_names
                )
                + (
                    f"Successfully installed {', '.join(completed_names)}\n"
                    if completed_names
                    else ""
                )
            )
            stderr = (
                "ERROR: Could not install packages due to an OSError: "
                "simulated partial failure injected by ci-sync-trace "
                f"(completed={completed_names}, remaining={remaining_names}).\n"
            )
            returncode = 1
            failed_at = {
                "completed_packages": completed_names,
                "remaining_packages": remaining_names,
                "receipts": receipts,
            }

        result_data = {
            "returncode": returncode,
            "outcome": self.outcome,
            "completed_packages": [d["name"] for d in completed],
            "receipts": receipts,
            "failed_at": failed_at,
            "stdout_tail": stdout[-800:],
            "stderr_tail": stderr[-800:],
        }
        self._emit("install_result", result_data)
        return FakePipProcess(
            returncode=returncode, stdout_text=stdout, stderr_text=stderr
        )


@contextmanager
def install_boundary(recorder: InstallBoundaryRecorder) -> Iterator[None]:
    """Patch the pip subprocess seam and the network prefetch best-effort hook."""
    original_subprocess_run = pip_utils.subprocess_run
    original_prefetch = None
    try:
        from pipenv.utils import prefetch as prefetch_module

        original_prefetch = prefetch_module.prefetch_wheels
        prefetch_module.prefetch_wheels = lambda *args, **kwargs: None  # type: ignore[assignment]
    except Exception:  # noqa: BLE001
        prefetch_module = None  # type: ignore[assignment]

    pip_utils.subprocess_run = recorder  # type: ignore[assignment]
    try:
        yield
    finally:
        pip_utils.subprocess_run = original_subprocess_run
        if original_prefetch is not None:
            try:
                from pipenv.utils import prefetch as prefetch_module

                prefetch_module.prefetch_wheels = original_prefetch
            except Exception:  # noqa: BLE001
                pass
