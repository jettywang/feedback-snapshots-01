"""DLP acceptance scenario: supplier JUnit export boundary.

Synthetic secrets stand in for vendor credentials.  The authorization grant
(``acceptance/dlp_chain/supplier-grant.json``) declares:

* ``setup`` captures are public -- the ``PUBLIC-SETUP-TRACE-*`` marker must
  survive into the supplier XML;
* ``call`` and ``teardown`` captures and failure text for these nodes are
  node-specific restricted -- every ``CALL-SECRET-*`` / ``TEARDOWN-SECRET-*``
  value must be replaced by a placeholder in ``public-supplier.xml``.

The suite combines, in one real pytest session:

* two parameter instances sharing the display name ``test_supplier_order`` but
  carrying distinct per-instance secrets and each stacking a business
  assertion failure (call) with a cleanup failure (teardown);
* a ``retry_once`` node with the same nodeid re-executed once: attempt 1 stacks
  a call failure with a teardown failure, attempt 2 passes while emitting new
  attempt-scoped secrets whose sections accumulate on the same item.
"""

from __future__ import annotations

import logging

import pytest

logger = logging.getLogger("dlp_supplier")

SETUP_PUBLIC_TOKEN = "PUBLIC-SETUP-TRACE-7H2K9"

CALL_SECRETS = {
    "ALPHA": "CALL-SECRET-ALPHA-9Q3X",
    "BETA": "CALL-SECRET-BETA-4W8T",
}
TEARDOWN_SECRETS = {
    "ALPHA": "TEARDOWN-SECRET-ALPHA-8M2P",
    "BETA": "TEARDOWN-SECRET-BETA-3Z7R",
}

RETRY_CALL_SECRETS = {1: "CALL-SECRET-RETRY-R1-1A", 2: "CALL-SECRET-RETRY-R2-2B"}
RETRY_TEARDOWN_SECRETS = {
    1: "TEARDOWN-SECRET-RETRY-R1-5C",
    2: "TEARDOWN-SECRET-RETRY-R2-6D",
}


@pytest.fixture
def supplier_vault(request: pytest.FixtureRequest):
    case = request.node.callspec.params["case"]  # type: ignore[attr-defined]
    tag = str(case).upper()

    # Setup phase: approved public trace (stdout + log capture).
    print(f"[setup] supplier bootstrap public trace={SETUP_PUBLIC_TOKEN} case={tag}")
    logger.warning(
        "setup capture public token=%s case=%s", SETUP_PUBLIC_TOKEN, tag
    )

    vault = {
        "case": tag,
        "call_secret": CALL_SECRETS[tag],
        "teardown_secret": TEARDOWN_SECRETS[tag],
    }
    yield vault

    # Teardown phase: restricted cleanup diagnostic + stacked cleanup failure.
    print(
        f"[teardown] release supplier vault case={tag} "
        f"key={vault['teardown_secret']}"
    )
    logger.warning(
        "teardown capture case=%s key=%s", tag, vault["teardown_secret"]
    )
    raise RuntimeError(
        f"supplier cleanup failed for case={tag}: vault release error "
        f"(teardown key {vault['teardown_secret']})"
    )


@pytest.mark.parametrize("case", ["alpha", "beta"])
def test_supplier_order(case: str, supplier_vault: dict) -> None:
    """Two parameter instances share this display name but are distinct runs."""
    tag = case.upper()
    call_secret = CALL_SECRETS[tag]

    print(f"[call] business order check case={tag} token={call_secret}")
    logger.warning("call capture case=%s token=%s", tag, call_secret)

    # Business assertion failure whose reason embeds the restricted call token.
    assert False, (
        f"business assertion failed for case={tag}: order check rejected "
        f"(call token {call_secret})"
    )


@pytest.fixture
def retry_cleanup(request: pytest.FixtureRequest):
    attempt = int(getattr(request.node, "_dlp_attempt", 1))
    yield
    teardown_secret = RETRY_TEARDOWN_SECRETS[attempt]
    print(
        f"[teardown] retry cleanup attempt={attempt} key={teardown_secret}"
    )
    logger.warning(
        "retry teardown capture attempt=%s key=%s", attempt, teardown_secret
    )
    if attempt == 1:
        # Stacked cleanup failure on the first (failed) attempt only.
        raise RuntimeError(
            f"retry cleanup failure on attempt 1 "
            f"(teardown key {teardown_secret})"
        )


@pytest.mark.retry_once
def test_retry_same_name(
    request: pytest.FixtureRequest, retry_cleanup: None
) -> None:
    """Same nodeid is executed twice; each attempt is a new report instance."""
    attempt = int(getattr(request.node, "_dlp_attempt", 1))
    call_secret = RETRY_CALL_SECRETS[attempt]

    print(f"[call] retry same-name node attempt={attempt} token={call_secret}")
    logger.warning(
        "retry call capture attempt=%s token=%s", attempt, call_secret
    )

    if attempt == 1:
        # Business assertion failure on attempt 1, stacked with the fixture
        # teardown failure from retry_cleanup.
        raise AssertionError(
            f"retry same-name case business failure on attempt 1 "
            f"(call token {call_secret})"
        )

    print("[call] retry attempt 2 business check passed")
