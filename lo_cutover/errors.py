"""Errors for the large-object cutover service.

The scenario distinguishes three ways a credential can fail to resolve to the
original complete bytes:

* the credential was never committed (a segmented upload was cancelled or is
  still in flight) -- the half object must not be downloadable;
* the credential has not been migrated to the authoritative cluster yet and
  the safe fallback cannot find it;
* the bytes actually stored for a credential do not match the recorded digest
  (the signature of an OID collision / same-number wrong object).
"""

from __future__ import annotations


class LoCutoverError(RuntimeError):
    """Base class for all lo_cutover failures."""


class CredentialUnavailable(LoCutoverError):
    """A credential does not currently resolve to a complete committed object.

    ``reason`` is one of:

    * ``"not_found"``: no committed business row references the credential in
      either cluster (cancelled / unknown / still uploading);
    * ``"not_migrated"``: the authoritative cluster has no copy and the source
      cluster is unreachable for fallback;
    * ``"incomplete"``: only an uncommitted/abandoned upload session exists.
    """

    def __init__(self, credential: str, reason: str = "not_found", detail: str = ""):
        self.credential = credential
        self.reason = reason
        self.detail = detail
        super().__init__(
            f"credential {credential!r} is unavailable ({reason})"
            + (f": {detail}" if detail else "")
        )


class DigestMismatch(LoCutoverError):
    """Streamed bytes differ from the credential's recorded digest/length."""

    def __init__(self, credential: str, expected_sha: str, actual_sha: str,
                 expected_len: int, actual_len: int, where: str = ""):
        self.credential = credential
        self.expected_sha = expected_sha
        self.actual_sha = actual_sha
        self.expected_len = expected_len
        self.actual_len = actual_len
        self.where = where
        super().__init__(
            f"digest mismatch for {credential!r}{(' @ ' + where) if where else ''}: "
            f"sha {expected_sha} != {actual_sha}, len {expected_len} != {actual_len}"
        )


class UploadCancelled(LoCutoverError):
    """Raised inside a segmented upload to abort its transaction."""

    def __init__(self, credential: str, upload_id: str = ""):
        self.credential = credential
        self.upload_id = upload_id
        super().__init__(f"upload {upload_id or credential!r} cancelled")
