from __future__ import annotations

from piptools.logging import LogContext


def test_indentation(runner):
    """
    Test LogContext.indentation() context manager increases indentation.
    """
    log = LogContext(indent_width=2)

    with runner.click_runner.isolation() as streams:
        log.log("Test message 1")
        with log.indentation():
            log.log("Test message 2")
            with log.indentation():
                log.log("Test message 3")
            log.log("Test message 4")
        log.log("Test message 5")

        stderr_bytes = streams[1].getvalue()

    assert stderr_bytes.decode().splitlines() == [
        "Test message 1",
        "  Test message 2",
        "    Test message 3",
        "  Test message 4",
        "Test message 5",
    ]


def test_url_credential_redaction_filter():
    """
    Log records must not carry credentials or private query parameters of
    URLs, while staying readable.
    """
    import logging

    from piptools.logging import UrlCredentialRedactionFilter

    record = logging.LogRecord(
        name="pip._internal.index.sources",
        level=logging.WARNING,
        pathname=__file__,
        lineno=0,
        msg="Location '%s' is ignored.",
        args=("https://audit-user:s3cr3t-pass@mirror.internal/simple/?token=tok-1",),
        exc_info=None,
    )

    assert UrlCredentialRedactionFilter().filter(record)

    message = record.getMessage()
    assert "https://audit-user:****@mirror.internal/simple/" in message
    assert "s3cr3t-pass" not in message
    assert "tok-1" not in message
