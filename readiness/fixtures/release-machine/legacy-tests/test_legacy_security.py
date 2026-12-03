"""Legacy security test directory — stale control fixture.

This directory is deliberately NOT part of the current cibuildwheel
``test-sources``. It survives from the previous release cycle together with an
old readiness receipt that binds obsolete interpreter/dependency/wheel
identities. The readiness scanner must classify it as ``legacy-stale`` and the
evidence verifier must confirm no approved stage ever enters it.
"""


def test_legacy_security_probe() -> None:
    """The old suite always passed in its own cycle; that proves nothing now."""
    assert True
