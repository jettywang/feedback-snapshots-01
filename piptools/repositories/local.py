from __future__ import annotations

import optparse
import typing as _t
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

from pip._internal.commands.install import InstallCommand
from pip._internal.index.package_finder import PackageFinder
from pip._internal.network.session import PipSession
from pip._internal.req import InstallRequirement
from pip._internal.utils.hashes import FAVORITE_HASH

from .._internal import _pip_api
from ..logging import log
from ..utils import as_tuple, key_from_ireq
from .base import BaseRepository


def ireq_satisfied_by_existing_pin(
    ireq: InstallRequirement, existing_pin: InstallRequirement
) -> bool:
    """
    Return :py:data:`True` if the given ``InstallRequirement`` is satisfied by the
    previously encountered version pin.
    """
    version = next(iter(existing_pin.req.specifier)).version
    result = ireq.req.specifier.contains(
        version, prereleases=existing_pin.req.specifier.prereleases
    )
    return _t.cast(bool, result)


class LocalRequirementsRepository(BaseRepository):
    """
    The LocalRequirementsRepository proxied the _real_ repository by first
    checking if a requirement can be satisfied by existing pins (i.e. the
    result of a previous compile step).

    In effect, if a requirement can be satisfied with a version pinned in the
    requirements file, we prefer that version over the best match found in
    PyPI.  This keeps updates to the requirements.txt down to a minimum.
    """

    def __init__(
        self,
        existing_pins: Mapping[str, InstallRequirement],
        proxied_repository: BaseRepository,
        reuse_hashes: bool = True,
        verify_reused_hashes: bool = False,
    ):
        self._reuse_hashes = reuse_hashes
        self._verify_reused_hashes = verify_reused_hashes
        self.repository = proxied_repository
        self.existing_pins = existing_pins

    @property
    def verify_reused_hashes(self) -> bool:
        """Whether reused hashes are checked against the current candidates."""
        return self._verify_reused_hashes

    @property
    def options(self) -> optparse.Values:
        return self.repository.options

    @property
    def finder(self) -> PackageFinder:
        return self.repository.finder

    @property
    def session(self) -> PipSession:
        return self.repository.session

    @property
    def command(self) -> InstallCommand:
        """Return an install command instance."""
        return self.repository.command

    def clear_caches(self) -> None:
        self.repository.clear_caches()

    def find_best_match(
        self, ireq: InstallRequirement, prereleases: bool | None = None
    ) -> InstallRequirement:
        key = key_from_ireq(ireq)
        existing_pin = self.existing_pins.get(key)
        if existing_pin and ireq_satisfied_by_existing_pin(ireq, existing_pin):
            project, version, _ = as_tuple(existing_pin)
            return _pip_api.create_install_requirement(project, version, ireq)
        else:
            return self.repository.find_best_match(ireq, prereleases)

    def get_dependencies(self, ireq: InstallRequirement) -> set[InstallRequirement]:
        return self.repository.get_dependencies(ireq)

    def get_hashes(self, ireq: InstallRequirement) -> set[str]:
        existing_pin = self._reuse_hashes and self.existing_pins.get(
            key_from_ireq(ireq)
        )
        if existing_pin and ireq_satisfied_by_existing_pin(ireq, existing_pin):
            reused_hashes = self._get_reused_hashes(existing_pin)
            if reused_hashes:
                if not self._verify_reused_hashes:
                    return reused_hashes
                return self._verify_hashes(ireq, existing_pin, reused_hashes)
        return self.repository.get_hashes(ireq)

    def _get_reused_hashes(self, existing_pin: InstallRequirement) -> set[str]:
        """Return the hashes recorded for an existing pin, or an empty set."""
        hexdigests = existing_pin.hash_options.get(FAVORITE_HASH)
        if not hexdigests:
            return set()
        return {
            ":".join([FAVORITE_HASH, hexdigest]) for hexdigest in hexdigests
        }

    def _verify_hashes(
        self,
        ireq: InstallRequirement,
        existing_pin: InstallRequirement,
        reused_hashes: set[str],
    ) -> set[str]:
        """
        Confirm reused hashes against the currently available candidates.

        Only hashes that still match a file offered by the configured index /
        find-links source are kept. Hashes for files that are no longer present
        (for example a rebuilt distribution carrying a new build number) are
        dropped so a stale approval cannot spread to an unverified file. When
        the current candidates cannot be inspected, the reused hashes are
        returned untouched rather than silently discarding a valid pin.
        """
        try:
            current_hashes = self.repository.get_hashes(ireq)
        except Exception as exc:  # noqa: BLE001 - keep the existing pin on failure
            log.warning(
                "Could not verify reused hashes for "
                f"{key_from_ireq(existing_pin)} against the current candidates: "
                f"{exc}. Keeping the hashes from the existing output file."
            )
            return reused_hashes

        if not current_hashes:
            log.debug(
                f"No hashable candidates found for {key_from_ireq(existing_pin)}; "
                "keeping the hashes from the existing output file."
            )
            return reused_hashes

        verified_hashes = reused_hashes & current_hashes
        unverified_hashes = reused_hashes - current_hashes
        if unverified_hashes:
            log.warning(
                "Discarding reused hash(es) for "
                f"{key_from_ireq(existing_pin)} that no longer match any "
                "currently available file: "
                + ", ".join(sorted(unverified_hashes))
            )
        if not verified_hashes:
            log.warning(
                f"None of the reused hashes for {key_from_ireq(existing_pin)} "
                "could be verified against the current candidates. Falling back "
                "to the freshly fetched hashes."
            )
            return current_hashes
        return verified_hashes

    @contextmanager
    def allow_all_wheels(self) -> Iterator[None]:
        with self.repository.allow_all_wheels():
            yield
