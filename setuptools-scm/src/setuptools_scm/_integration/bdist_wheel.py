"""bdist_wheel mixin that keeps SCM egg-info JSON out of wheels.

``egg_info`` writes ``scm_version.json`` / ``scm_file_list.json`` for sdist
fallback discovery. setuptools' ``egg2dist`` copies unknown egg-info files
into ``.dist-info``, so wheels would otherwise ship them. Wheels already
have ``METADATA`` and ``RECORD``; strip our files after conversion.
"""

from __future__ import annotations

import logging

from pathlib import Path
from typing import TYPE_CHECKING

from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from vcs_versioning._scm_metadata import SCM_FILE_LIST_FILENAME
from vcs_versioning._scm_metadata import SCM_VERSION_FILENAME

from .version_files import get_version_file_ledger
from .version_files import reconcile_wheel_delivery

if TYPE_CHECKING:
    # Typing-only base -- see ``ScmBdistWheelMixin`` for why the mixin has no
    # runtime base class.
    _MixinBase = _bdist_wheel
else:
    _MixinBase = object

log = logging.getLogger(__name__)

_SCM_DIST_INFO_FILES = (SCM_VERSION_FILENAME, SCM_FILE_LIST_FILENAME)


def _unlink_scm_metadata(distinfo_path: Path) -> None:
    """Remove SCM metadata files from a ``.dist-info`` directory if present."""
    for name in _SCM_DIST_INFO_FILES:
        (distinfo_path / name).unlink(missing_ok=True)


def _find_built_wheel(distribution: object, dist_dir: str | Path) -> Path | None:
    """Locate the wheel just produced, preferring ``Distribution.dist_files``."""
    dist_files = getattr(distribution, "dist_files", [])
    for command_name, _python_tag, wheel_path in reversed(dist_files):
        if command_name == "bdist_wheel" and str(wheel_path).endswith(".whl"):
            candidate = Path(wheel_path)
            if candidate.is_file():
                return candidate
    wheels = sorted(Path(dist_dir).glob("*.whl"), key=lambda path: path.stat().st_mtime)
    return wheels[-1] if wheels else None


class ScmBdistWheelMixin(_MixinBase):
    """Mixin that strips SCM egg-info JSON from wheels and records delivery.

    No runtime base class: projects commonly register a ``bdist_wheel``
    derived from the standalone ``wheel`` package rather than from
    setuptools' vendored copy, and those two hierarchies are disjoint.
    Inheriting here would put setuptools' ``bdist_wheel`` ahead of the
    project's class in the wrapped MRO (#1529).
    """

    def run(self) -> None:
        super().run()
        self._record_version_file_delivery()

    def egg2dist(self, egginfo_path: str, distinfo_path: str) -> None:
        super().egg2dist(egginfo_path, distinfo_path)
        _unlink_scm_metadata(Path(distinfo_path))

    def _record_version_file_delivery(self) -> None:
        """Mark build_py ledger records that landed in the produced wheel.

        Recording is best-effort observability: any reconciliation failure
        must never turn a successful wheel build into a failure.
        """
        try:
            ledger = get_version_file_ledger(self.distribution)
            if ledger is None:
                return
            wheel_path = _find_built_wheel(self.distribution, self.dist_dir)
            if wheel_path is None:
                log.debug("No built wheel found for version-file delivery record")
                return
            delivered = reconcile_wheel_delivery(ledger, wheel_path)
            if delivered:
                log.info(
                    "Recorded %d version file(s) delivered into wheel %s",
                    len(delivered),
                    wheel_path.name,
                )
        except Exception:
            log.debug(
                "version-file wheel delivery reconciliation failed",
                exc_info=True,
            )


class bdist_wheel(ScmBdistWheelMixin, _bdist_wheel):
    """Default bdist_wheel that omits SCM metadata from wheels."""
