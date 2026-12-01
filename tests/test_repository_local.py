from __future__ import annotations

from contextlib import contextmanager

import pytest

from piptools.repositories.local import LocalRequirementsRepository
from piptools.utils import key_from_ireq

EXPECTED = {"sha256:5e6071ee6e4c59e0d0408d366fe9b66781d2cf01be9a6e19a2433bb3c5336330"}


class StubRepository:
    """A minimal proxied repository whose reported hashes can be controlled."""

    def __init__(self, hashes, *, raises=None):
        self._hashes = hashes
        self._raises = raises
        self.get_hashes_calls = 0

    def get_hashes(self, ireq):
        self.get_hashes_calls += 1
        if self._raises is not None:
            raise self._raises
        return set(self._hashes)

    @contextmanager
    def allow_all_wheels(self):
        yield


def test_get_hashes_local_repository_cache_miss(
    capsys, pip_conf, from_line, pypi_repository
):
    existing_pins = {}
    local_repository = LocalRequirementsRepository(existing_pins, pypi_repository)
    with local_repository.allow_all_wheels():
        hashes = local_repository.get_hashes(from_line("small-fake-a==0.1"))
        assert hashes == EXPECTED
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_get_hashes_local_repository_cache_hit(from_line, repository):
    # Create an install requirement with the hashes included in its options
    hash_options = {"sha256": [entry.split(":")[1] for entry in EXPECTED]}
    req = from_line("small-fake-a==0.1", hash_options=hash_options)
    existing_pins = {key_from_ireq(req): req}

    # Use fake repository so that we know the hashes are coming from cache
    local_repository = LocalRequirementsRepository(existing_pins, repository)
    with local_repository.allow_all_wheels():
        hashes = local_repository.get_hashes(from_line("small-fake-a==0.1"))
        assert hashes == EXPECTED


NONSENSE = {"sha256:NONSENSE"}


@pytest.mark.parametrize(
    ("reuse_hashes", "expected"), ((True, NONSENSE), (False, EXPECTED))
)
def test_toggle_reuse_hashes_local_repository(
    capsys, pip_conf, from_line, pypi_repository, reuse_hashes, expected
):
    # Create an install requirement with the hashes included in its options
    hash_options = {"sha256": [entry.split(":")[1] for entry in NONSENSE]}
    req = from_line("small-fake-a==0.1", hash_options=hash_options)
    existing_pins = {key_from_ireq(req): req}

    local_repository = LocalRequirementsRepository(
        existing_pins, pypi_repository, reuse_hashes=reuse_hashes
    )
    with local_repository.allow_all_wheels():
        assert local_repository.get_hashes(from_line("small-fake-a==0.1")) == expected
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def _pin_with_hashes(from_line, line, hashes):
    hash_options = {"sha256": [entry.split(":")[1] for entry in hashes]}
    req = from_line(line, hash_options=hash_options)
    return {key_from_ireq(req): req}


def test_verify_reused_hashes_keeps_matching_hash(from_line):
    old_hashes = {"sha256:OLD", "sha256:SHARED"}
    current_hashes = {"sha256:NEW", "sha256:SHARED"}
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    stub = StubRepository(current_hashes)
    local_repository = LocalRequirementsRepository(
        existing_pins, stub, verify_reused_hashes=True
    )

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    assert result == {"sha256:SHARED"}
    assert stub.get_hashes_calls == 1


def test_verify_reused_hashes_drops_unverified_build_number(from_line):
    # The rebuilt distribution (new build number) no longer ships the old file.
    old_hashes = {"sha256:OLD-BUILD-1"}
    current_hashes = {"sha256:NEW-BUILD-2"}
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    stub = StubRepository(current_hashes)
    local_repository = LocalRequirementsRepository(
        existing_pins, stub, verify_reused_hashes=True
    )

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    # Nothing reused could be confirmed, so only the freshly fetched hash stays.
    assert result == {"sha256:NEW-BUILD-2"}


def test_verify_reused_hashes_keeps_unaffected_pin_separate(from_line):
    # A patched package and an unaffected package coexist in the same file.
    patched_old = {"sha256:PATCHED-OLD"}
    patched_current = {"sha256:PATCHED-NEW"}
    stable_old = {"sha256:STABLE-OLD"}
    stable_current = {"sha256:STABLE-OLD"}

    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", patched_old
    )
    existing_pins.update(
        _pin_with_hashes(from_line, "small-fake-b==0.2", stable_old)
    )

    class TwoPackageStub(StubRepository):
        def get_hashes(self, ireq):
            self.get_hashes_calls += 1
            if key_from_ireq(ireq) == key_from_ireq(
                from_line("small-fake-a==0.1")
            ):
                return set(patched_current)
            return set(stable_current)

    stub = TwoPackageStub([])
    local_repository = LocalRequirementsRepository(
        existing_pins, stub, verify_reused_hashes=True
    )

    patched = local_repository.get_hashes(from_line("small-fake-a==0.1"))
    stable = local_repository.get_hashes(from_line("small-fake-b==0.2"))

    assert patched == {"sha256:PATCHED-NEW"}
    assert stable == {"sha256:STABLE-OLD"}


def test_verify_reused_hashes_without_flag_trusts_old_hash(from_line):
    old_hashes = {"sha256:OLD-BUILD-1"}
    current_hashes = {"sha256:NEW-BUILD-2"}
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    stub = StubRepository(current_hashes)
    # Default behaviour: verification is opt-in, so the index is never queried.
    local_repository = LocalRequirementsRepository(existing_pins, stub)

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    assert result == old_hashes
    assert stub.get_hashes_calls == 0


def test_verify_reused_hashes_keeps_old_on_lookup_failure(from_line):
    old_hashes = {"sha256:OLD"}
    stub = StubRepository([], raises=RuntimeError("index unreachable"))
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    local_repository = LocalRequirementsRepository(
        existing_pins, stub, verify_reused_hashes=True
    )

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    # The old, previously approved hashes are preserved when verification fails.
    assert result == old_hashes


def test_verify_reused_hashes_keeps_old_when_no_hashable_candidate(from_line):
    old_hashes = {"sha256:OLD"}
    stub = StubRepository(set())
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    local_repository = LocalRequirementsRepository(
        existing_pins, stub, verify_reused_hashes=True
    )

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    assert result == old_hashes


def test_no_reuse_hashes_ignores_verification_flag(from_line):
    old_hashes = {"sha256:OLD"}
    current_hashes = {"sha256:CURRENT"}
    existing_pins = _pin_with_hashes(
        from_line, "small-fake-a==0.1", old_hashes
    )
    stub = StubRepository(current_hashes)
    local_repository = LocalRequirementsRepository(
        existing_pins,
        stub,
        reuse_hashes=False,
        verify_reused_hashes=True,
    )

    result = local_repository.get_hashes(from_line("small-fake-a==0.1"))

    assert result == current_hashes

