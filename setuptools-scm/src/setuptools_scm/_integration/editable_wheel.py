"""editable_wheel mixin that records version-file delivery for PEP 660 builds.

The editable command runs ``build_py`` with a per-build temporary
``build_lib``; strict mode then links the staged tree into the persistent
``build/__editable__.<name>-<tag>/`` auxiliary directory that the generated
finder imports from.  After the editable wheel is produced this mixin
reconciles the build-py ledger records against that wheel and the auxiliary
tree, so an editable build's version files carry the same phase/target
provenance as ordinary wheels.

Like the other command mixins this one has no runtime base class: the wrapped
project command keeps its own MRO and ``super()`` delegates correctly.
"""

from __future__ import annotations

import logging

from pathlib import Path
from typing import TYPE_CHECKING

from setuptools.command.editable_wheel import editable_wheel as _editable_wheel

from .version_files import get_version_file_ledger
from .version_files import reconcile_editable_delivery

if TYPE_CHECKING:
    _MixinBase = _editable_wheel
else:
    _MixinBase = object

log = logging.getLogger(__name__)


def _find_built_editable_wheel(dist_dir: str | Path) -> Path | None:
    wheels = sorted(Path(dist_dir).glob("*.whl"), key=lambda path: path.stat().st_mtime)
    return wheels[-1] if wheels else None


class ScmEditableWheelRecordMixin(_MixinBase):
    """Record where build_py version files were delivered in an editable build."""

    def run(self) -> None:
        super().run()
        self._record_editable_delivery()

    def _record_editable_delivery(self) -> None:
        try:
            ledger = get_version_file_ledger(self.distribution)
            if ledger is None:
                return
            wheel_path = _find_built_editable_wheel(self.dist_dir)
            delivered = reconcile_editable_delivery(
                ledger,
                wheel_path=wheel_path,
                project_dir=self.project_dir,
                mode=getattr(self, "mode", None),
            )
            if delivered:
                log.info(
                    "Recorded %d version file(s) delivered by editable build",
                    len(delivered),
                )
        except Exception:
            log.debug(
                "version-file editable delivery reconciliation failed",
                exc_info=True,
            )


class editable_wheel(ScmEditableWheelRecordMixin, _editable_wheel):
    """Default editable_wheel command with version-file delivery recording."""
