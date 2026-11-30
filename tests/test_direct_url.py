from __future__ import annotations

import copy
import dataclasses
import pickle
from typing import Any

import pytest

from packaging.direct_url import (
    ArchiveInfo,
    DirectUrl,
    DirectUrlValidationError,
    DirInfo,
    OriginType,
    SourceOrigin,
    VcsInfo,
    _strip_url,
)


@pytest.mark.parametrize(
    "direct_url_dict",
    [
        {
            "url": "file:///projects/myproject",
            "dir_info": {},
        },
        {
            "url": "file:///projects/myproject",
            "dir_info": {"editable": True},
        },
        {
            "url": "file:///projects/myproject",
            "dir_info": {"editable": False},
        },
        {
            "url": "https://example.com/archive.zip",
            "archive_info": {
                "hashes": {"sha256": "f" * 40},
            },
        },
        {
            "url": "https://g.c/user/repo.git",
            "vcs_info": {
                "vcs": "git",
                "commit_id": "a" * 40,
                "requested_revision": "main",
            },
        },
    ],
)
def test_direct_url_round_trips(direct_url_dict: dict[str, object]) -> None:
    assert DirectUrl.from_dict(direct_url_dict).to_dict() == direct_url_dict


def test_legacy_hash_populates_hashes() -> None:
    direct_url = DirectUrl.from_dict(
        {
            "url": "https://example.com/archive.zip",
            "archive_info": {
                "hash": "sha256=" + "f" * 40,
            },
        }
    )
    assert direct_url.archive_info
    assert direct_url.archive_info.hashes == {"sha256": "f" * 40}


def test_to_dict_generate_legacy_hash() -> None:
    direct_url = DirectUrl(
        url="https://example.com/archive.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 40}),
    )
    assert "hash" not in direct_url.to_dict()["archive_info"]
    assert (
        direct_url.to_dict(generate_legacy_hash=True)["archive_info"]["hash"]
        == "sha256=" + "f" * 40
    )


def test_to_dict_generate_legacy_hash_no_hashes() -> None:
    direct_url = DirectUrl(
        url="https://example.com/archive.zip",
        archive_info=ArchiveInfo(),
    )
    assert "hash" not in direct_url.to_dict(generate_legacy_hash=True)["archive_info"]


def test_to_dict_generate_legacy_hash_multiple_hashes() -> None:
    direct_url = DirectUrl(
        url="https://example.com/archive.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 40, "md5": "1" * 32}),
    )
    assert (
        direct_url.to_dict(generate_legacy_hash=True)["archive_info"]["hash"]
        == "sha256=" + "f" * 40
    )


def test_validate_archive_info_hashes() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Hash values must be strings in 'archive_info.hashes'",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/archive.zip",
                "archive_info": {
                    "hashes": {"md5": 12345},
                },
            }
        )


def test_validate_archive_info_hash_invalid_format() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=(
            r"Invalid hash format \(expected '<algorithm>=<hash>'\) "
            r"in 'archive_info.hash'"
        ),
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/archive.zip",
                "archive_info": {
                    "hash": "md5:12345",
                },
            }
        )


def test_validate_archive_info_hash_missing_in_hashes() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Algorithm 'md5' used in hash field is not present in hashes field",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/archive.zip",
                "archive_info": {
                    "hashes": {"sha256": "f" * 40},
                    "hash": "md5=12345",
                },
            }
        )


def test_validate_archive_info_hash_different_in_hashes() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=(
            r"Algorithm 'md5' used in hash field has different value in hashes field "
            r"in 'archive_info.hash'"
        ),
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/archive.zip",
                "archive_info": {
                    "hashes": {"md5": "123456"},
                    "hash": "md5=12345",
                },
            }
        )


def test_validate_archive_info_hash_same_in_hashes() -> None:
    DirectUrl.from_dict(
        {
            "url": "https://example.com/archive.zip",
            "archive_info": {
                "hashes": {"md5": "123456"},
                "hash": "md5=123456",
            },
        }
    )


@pytest.mark.parametrize(
    "direct_url_dict",
    [
        {
            "url": "file:///projects/myproject",
        },
        {
            "url": "https://example.com/archive.zip",
            "archive_info": {},
            "dir_info": {},
        },
        {
            "url": "https://g.c/user/repo.git",
            "vcs_info": {
                "vcs": "git",
                "commit_id": "a" * 40,
            },
            "archive_info": {},
        },
    ],
)
def test_one_info_field(direct_url_dict: dict[str, object]) -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Exactly one of vcs_info, archive_info, dir_info must be present",
    ):
        DirectUrl.from_dict(direct_url_dict)


def test_dir_info_url_scheme_file() -> None:
    DirectUrl.from_dict(
        {
            "url": "file:///home/myproject",
            "dir_info": {},
        }
    )
    with pytest.raises(
        DirectUrlValidationError,
        match=r"URL scheme must be file:// when dir_info is present",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/projects/myproject",
                "dir_info": {},
            }
        )


@pytest.mark.parametrize(
    "url",
    [
        "FILE:///home/myproject",
        "File:///home/myproject",
        "file:/home/myproject",
        "file://localhost/home/myproject",
    ],
)
def test_dir_info_url_file_absolute_case_insensitive(url: str) -> None:
    """Per RFC 3986 §3.1, URL schemes are case-insensitive; all variants of
    absolute file URLs must be accepted when dir_info is present."""
    DirectUrl.from_dict({"url": url, "dir_info": {}})


@pytest.mark.parametrize(
    "url",
    [
        "file:relative",
        "file:./relative",
        "file:",
        "file://relative",
        "file://localhost",
    ],
)
def test_dir_info_url_requires_absolute_file_url(url: str) -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"File URL must be absolute when dir_info is present",
    ):
        DirectUrl.from_dict({"url": url, "dir_info": {}})


def test_missing_url() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Missing required value in 'url'",
    ):
        DirectUrl.from_dict(
            {
                "dir_info": {},
            }
        )


def test_commit_id_type() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Unexpected type int \(expected str\) in 'vcs_info.commit_id'",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://g.c/user/repo.git",
                "vcs_info": {"vcs": "git", "commit_id": 12345},
            }
        )


def test_validate() -> None:
    direct_url = DirectUrl(url="file:///projects/myproject", dir_info=DirInfo())
    direct_url.validate()


def test_validate_error() -> None:
    direct_url = DirectUrl(url="file:///projects/myproject")
    with pytest.raises(DirectUrlValidationError):
        direct_url.validate()


@pytest.mark.parametrize(
    ("url", "safe_user_passwords", "expected_url"),
    [
        ("https://g.c/user/repo.git", ["git"], "https://g.c/user/repo.git"),
        ("https://user:pass@g.c/user/repo.git", ["git"], "https://g.c/user/repo.git"),
        ("https://user:pa@ss@g.c/user/repo.git", ["git"], "https://g.c/user/repo.git"),
        ("ssh://git@g.c/user/repo.git", [], "ssh://g.c/user/repo.git"),
        ("ssh://git@g.c/user/repo.git", ["git"], "ssh://git@g.c/user/repo.git"),
        ("ssh://cvs@g.c/user/repo.git", ["git"], "ssh://g.c/user/repo.git"),
        ("ssh://cvs@g.c/user/repo.git", ["git", "cvs"], "ssh://cvs@g.c/user/repo.git"),
        (
            "https://${USER}:${PASSWORD}@g.c/user/repo.git",
            ["git"],
            "https://${USER}:${PASSWORD}@g.c/user/repo.git",
        ),
        (
            "https://user:${PASSWORD}@g.c/user/repo.git",
            ["git"],
            "https://g.c/user/repo.git",
        ),
        (
            "https://git:${PASSWORD}@g.c/user/repo.git",
            ["git"],
            "https://g.c/user/repo.git",
        ),
        (
            "https://${TOKEN}@g.c/user/repo.git",
            ["git"],
            "https://${TOKEN}@g.c/user/repo.git",
        ),
    ],
)
def test_strip_url(url: str, safe_user_passwords: list[str], expected_url: str) -> None:
    assert _strip_url(url, safe_user_passwords) == expected_url


def test_to_dict_strip_url() -> None:
    direct_url = DirectUrl(
        url="https://user:pass@g.c/user/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert direct_url.to_dict()["url"] == "https://g.c/user/repo.git"


def test_to_dict_strip_url_with_at_in_password() -> None:
    direct_url = DirectUrl(
        url="https://user:pa@ss@g.c/user/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert direct_url.to_dict()["url"] == "https://g.c/user/repo.git"


def test_to_dict_no_strip_url() -> None:
    direct_url = DirectUrl(
        url="https://user:pass@g.c/user/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert (
        direct_url.to_dict(strip_user_password=False)["url"]
        == "https://user:pass@g.c/user/repo.git"
    )


def test_to_dict_strip_url_git_safe_default() -> None:
    direct_url = DirectUrl(
        url="ssh://git@g.c/user/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert direct_url.to_dict()["url"] == "ssh://git@g.c/user/repo.git"


class _OldPickle:
    """Pickle as an instance of ``cls`` with ``state`` as the state."""

    def __init__(self, cls: type, state: dict[str, Any]) -> None:
        self.cls = cls
        self.state = state

    def __reduce__(self) -> tuple[Any, ...]:
        return object.__new__, (self.cls,), self.state


def _dict_state(value: object) -> object:
    """Make dataclasses (also nested ones) pickle like packaging 26.3 did,
    with the instance ``__dict__`` as the state."""
    if dataclasses.is_dataclass(value):
        state = {
            f.name: _dict_state(getattr(value, f.name))
            for f in dataclasses.fields(value)
        }
        return _OldPickle(type(value), state)
    if isinstance(value, (list, tuple)):
        return type(value)(_dict_state(v) for v in value)
    return value


_DIRECT_URLS = [
    DirectUrl(url="file:///p", dir_info=DirInfo(editable=True)),
    DirectUrl(
        url="https://e.com/a.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 40}),
        subdirectory="sub",
    ),
    DirectUrl(
        url="https://g.c/r.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40, requested_revision="v1"),
    ),
]


@pytest.mark.parametrize("direct_url", _DIRECT_URLS)
def test_pickle_roundtrip(direct_url: DirectUrl) -> None:
    assert pickle.loads(pickle.dumps(direct_url)) == direct_url
    assert copy.deepcopy(direct_url) == direct_url


@pytest.mark.parametrize("direct_url", _DIRECT_URLS)
def test_pickle_old_dict_state_loads(direct_url: DirectUrl) -> None:
    assert pickle.loads(pickle.dumps(_dict_state(direct_url))) == direct_url


def test_pickle_old_dict_state_unknown_key_rejected() -> None:
    state = {
        "url": "file:///p",
        "archive_info": None,
        "vcs_info": None,
        "dir_info": None,
        "subdirectory": None,
        "unknown": None,
    }
    data = pickle.dumps(_OldPickle(DirectUrl, state))
    with pytest.raises(TypeError, match="DirectUrl"):
        pickle.loads(data)


def test_pickle_old_dict_state_missing_optional_fields_loads() -> None:
    # A historical state that predates later dataclass fields loads using the
    # field defaults instead of being rejected.
    data = pickle.dumps(_OldPickle(DirectUrl, {"url": "file:///p"}))
    legacy = pickle.loads(data)
    assert legacy.url == "file:///p"
    assert legacy.archive_info is None
    assert legacy.vcs_info is None
    assert legacy.dir_info is None
    assert legacy.subdirectory is None
    assert legacy.origin is None


_FAKE_USER = "deploy-robot"
_FAKE_PASSWORD = "fake-token-9f3e2c1a"
_LOCAL_VCS_URL = (
    f"https://{_FAKE_USER}:{_FAKE_PASSWORD}@127.0.0.1:8443/internal/repo.git"
)
_RECORD_PATH = "/var/lib/deploy-system/direct_url/internal-repo.json"


def _authenticated_vcs_record() -> DirectUrl:
    return DirectUrl(
        url=_LOCAL_VCS_URL,
        vcs_info=VcsInfo(
            vcs="git",
            commit_id="a" * 40,
            requested_revision="main",
        ),
        origin=SourceOrigin(
            producer="deploy-system-2026.12",
            record_path=_RECORD_PATH,
        ),
    )


def test_source_origin_identified_and_limitations() -> None:
    full = SourceOrigin(producer="deploy", record_path="/x.json")
    assert full.identified
    assert full.limitations() == ()

    producer_only = SourceOrigin(producer="deploy")
    path_only = SourceOrigin(record_path="/x.json")
    assert producer_only.identified
    assert path_only.identified
    assert producer_only.limitations() == ()

    empty = SourceOrigin()
    assert not empty.identified
    limitations = empty.limitations()
    assert len(limitations) == 1
    assert "provenance" in limitations[0]


def test_source_origin_from_lock_file() -> None:
    origin = SourceOrigin.from_lock_file("pylock.toml", package="example")
    assert origin == SourceOrigin(record_path="pylock.toml#package=example")
    assert origin.identified
    assert SourceOrigin.from_lock_file("pylock.toml") == SourceOrigin(
        record_path="pylock.toml"
    )


def test_origin_round_trips_through_to_dict() -> None:
    direct_url = DirectUrl(
        url="https://127.0.0.1:8443/internal/repo.git",
        vcs_info=VcsInfo(
            vcs="git",
            commit_id="a" * 40,
            requested_revision="main",
        ),
        origin=SourceOrigin(
            producer="deploy-system-2026.12",
            record_path=_RECORD_PATH,
        ),
    )
    serialized = direct_url.to_dict()
    assert serialized["origin"] == {
        "producer": "deploy-system-2026.12",
        "record_path": _RECORD_PATH,
    }
    assert DirectUrl.from_dict(serialized) == direct_url


def test_origin_type_matches_info_field() -> None:
    vcs = DirectUrl(
        url="https://g.c/r.git", vcs_info=VcsInfo(vcs="git", commit_id="a" * 40)
    )
    archive = DirectUrl(
        url="https://e.com/a.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 64}),
    )
    directory = DirectUrl(url="file:///p", dir_info=DirInfo())
    assert vcs.origin_type is OriginType.vcs
    assert archive.origin_type is OriginType.archive
    assert directory.origin_type is OriginType.directory


def test_has_embedded_credentials() -> None:
    assert _authenticated_vcs_record().has_embedded_credentials()
    clean = DirectUrl(
        url="https://127.0.0.1:8443/internal/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert not clean.has_embedded_credentials()
    # Environment-variable placeholders still appear in the netloc.
    env_var = DirectUrl(
        url="https://${TOKEN}@127.0.0.1:8443/r.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    assert env_var.has_embedded_credentials()


def test_ticket_dict_strips_every_credential_character() -> None:
    direct_url = _authenticated_vcs_record()
    snapshot = dataclasses.asdict(direct_url)
    ticket = direct_url.to_ticket_dict()

    ticket_text = str(ticket)
    assert _FAKE_PASSWORD not in ticket_text
    assert _FAKE_USER not in ticket_text
    assert "fake-token" not in ticket_text
    assert ticket["url"] == "https://127.0.0.1:8443/internal/repo.git"
    assert ticket["credentials_stripped"] is True
    # The original object must not be rewritten.
    assert dataclasses.asdict(direct_url) == snapshot
    assert direct_url.url == _LOCAL_VCS_URL
    assert _FAKE_PASSWORD in direct_url.url


def test_ticket_dict_keeps_locator_and_identity_fields() -> None:
    direct_url = _authenticated_vcs_record()
    ticket = direct_url.to_ticket_dict()

    # Locator information that the external maintainer can use.
    assert ticket["url"] == "https://127.0.0.1:8443/internal/repo.git"
    assert ticket["vcs_info"]["commit_id"] == "a" * 40
    assert ticket["vcs_info"]["requested_revision"] == "main"
    assert ticket["vcs_info"]["vcs"] == "git"
    assert ticket["origin_type"] == "vcs"
    # Provenance identifies which artifact the record belongs to.
    assert ticket["origin"]["identified"] is True
    assert ticket["origin"]["producer"] == "deploy-system-2026.12"
    assert ticket["origin"]["record_path"] == _RECORD_PATH
    assert "limitations" not in ticket["origin"]


def test_ticket_dict_no_auth_record_not_flagged() -> None:
    direct_url = DirectUrl(
        url="file:///srv/builds/example",
        dir_info=DirInfo(editable=True),
        origin=SourceOrigin(producer="deploy-system-2026.12"),
    )
    ticket = direct_url.to_ticket_dict()
    assert ticket["credentials_stripped"] is False
    assert ticket["url"] == "file:///srv/builds/example"
    assert ticket["origin"]["identified"] is True
    assert ticket["origin_type"] == "directory"


def test_ticket_dict_env_var_credentials_are_kept() -> None:
    direct_url = DirectUrl(
        url="https://${USER}:${PASSWORD}@127.0.0.1:8443/r.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
        origin=SourceOrigin(producer="deploy-system-2026.12"),
    )
    ticket = direct_url.to_ticket_dict()
    assert ticket["url"] == "https://${USER}:${PASSWORD}@127.0.0.1:8443/r.git"
    assert ticket["credentials_stripped"] is False


def test_ticket_dict_legacy_record_without_origin_is_marked() -> None:
    direct_url = DirectUrl(
        url="https://example.com/archive.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 64}),
    )
    ticket = direct_url.to_ticket_dict()
    assert ticket["origin"]["identified"] is False
    limitations = ticket["origin"]["limitations"]
    assert len(limitations) == 1
    assert "identity" in limitations[0]
    assert ticket["origin_type"] == "archive"
    # Reconciliation data remains available despite the missing identity.
    assert ticket["archive_info"]["hashes"] == {"sha256": "f" * 64}
    assert ticket["url"] == "https://example.com/archive.zip"


def test_ticket_dict_empty_origin_is_marked_with_limitation() -> None:
    direct_url = DirectUrl(
        url="https://example.com/archive.zip",
        archive_info=ArchiveInfo(hashes={"sha256": "f" * 64}),
        origin=SourceOrigin(),
    )
    ticket = direct_url.to_ticket_dict()
    assert ticket["origin"]["identified"] is False
    assert "provenance" in ticket["origin"]["limitations"][0]


def test_ticket_dict_reconciles_with_original_record() -> None:
    direct_url = _authenticated_vcs_record()
    ticket = direct_url.to_ticket_dict()

    # Every non-secret field of the sanitized view matches the original.
    assert (
        ticket["vcs_info"] == direct_url.to_dict(strip_user_password=False)["vcs_info"]
    )
    assert ticket["url"] == _strip_url(direct_url.url, ("git",))
    assert "subdirectory" not in ticket


def test_origin_unknown_keys_still_accepted_when_none() -> None:
    # Historical entries without identity fields must remain readable.
    legacy = {
        "url": "https://example.com/archive.zip",
        "archive_info": {"hashes": {"sha256": "f" * 64}},
    }
    direct_url = DirectUrl.from_dict(legacy)
    assert direct_url.origin is None
    assert direct_url.to_dict(strip_user_password=False) == legacy


def test_origin_invalid_type_raises() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Unexpected type int \(expected .*Mapping.*\) in 'origin'",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/a.zip",
                "archive_info": {"hashes": {"sha256": "f" * 64}},
                "origin": 42,
            }
        )


def test_origin_field_invalid_type_raises() -> None:
    with pytest.raises(
        DirectUrlValidationError,
        match=r"Unexpected type int \(expected str\) in 'origin.producer'",
    ):
        DirectUrl.from_dict(
            {
                "url": "https://example.com/a.zip",
                "archive_info": {"hashes": {"sha256": "f" * 64}},
                "origin": {"producer": 1},
            }
        )


def test_origin_none_values_are_accepted() -> None:
    direct_url = DirectUrl.from_dict(
        {
            "url": "https://example.com/a.zip",
            "archive_info": {"hashes": {"sha256": "f" * 64}},
            "origin": {"producer": None, "record_path": None},
        }
    )
    assert direct_url.origin == SourceOrigin()
    assert not direct_url.origin.identified


def test_source_origin_pickle_roundtrip() -> None:
    origin = SourceOrigin(producer="deploy", record_path="/x.json")
    assert pickle.loads(pickle.dumps(origin)) == origin
    assert copy.deepcopy(origin) == origin
    empty = SourceOrigin()
    assert pickle.loads(pickle.dumps(empty)) == empty


def test_pickle_roundtrip_with_origin() -> None:
    direct_url = _authenticated_vcs_record()
    assert pickle.loads(pickle.dumps(direct_url)) == direct_url
    assert copy.deepcopy(direct_url) == direct_url


def test_pickle_old_dict_state_without_origin_loads() -> None:
    # Records pickled by packaging versions that had no origin field must
    # remain readable; origin simply comes back as None.
    direct_url = DirectUrl(
        url="https://g.c/r.git",
        vcs_info=VcsInfo(vcs="git", commit_id="a" * 40),
    )
    old_state = {
        "url": direct_url.url,
        "archive_info": None,
        "vcs_info": direct_url.vcs_info,
        "dir_info": None,
        "subdirectory": None,
    }
    legacy = pickle.loads(pickle.dumps(_OldPickle(DirectUrl, old_state)))
    assert legacy == direct_url
    assert legacy.origin is None
    ticket = legacy.to_ticket_dict()
    assert ticket["origin"]["identified"] is False
    assert ticket["origin"]["limitations"]
