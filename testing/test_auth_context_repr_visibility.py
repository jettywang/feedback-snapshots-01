# mypy: allow-untyped-defs
"""Release regressions for assertion objects carrying authentication context.

Service suites often build assertion objects that hold an authentication
context (tokens, credentials, ...). When such an assertion fails, the shared
terminal output is assembled through distinct paths depending on whether the
object's ``__repr__`` works:

* a working representation is rendered through the assertion comparison and
  locals formatters (``saferepr`` / ``safeformat``);
* a raising representation is replaced by the
  ``<[... raised in repr()] ...>`` placeholder produced by
  :func:`_pytest._io.saferepr._format_repr_exception`;
* PEP-678 exception notes are rendered from ``BaseException.__notes__`` by
  ``ExceptionInfo.exconly`` / ``stringify_exception``;
* local variables are rendered separately by
  ``FormattedExcinfo.repr_locals``.

The tests below use ``pytester`` to drive real pytest runs and assert, for
each path, that the fictional sensitive marker is handled by one and the same
visibility rule while the public record (assertion type, file location and the
ordinary boundary values) and the regular string diagnostics stay available.
"""

from __future__ import annotations

from _pytest.pytester import Pytester
import pytest

# A fictional sensitive marker. It only ever lives inside objects created in
# the generated test files; the rule under test is that every terminal output
# path treats it with identical visibility (never stripped or rewritten, and
# never injected into a path that only renders the public record).
SENSITIVE_MARKER = "S3CR3T-AUTH-TOKEN-VALUE"

# Ordinary, non-secret boundary values that must stay visible regardless of
# how the surrounding representation behaves.
PLAIN_DIAGNOSTIC = "plain string diagnostic"

# Explicit module name so file/location assertions are independent of the
# outer test function that requested the pytester run.
MODULE_NAME = "test_vis"

AUTH_SUITE = f"""
SENSITIVE = {SENSITIVE_MARKER!r}


class AuthContext:
    '''An assertion-side object with a working, informative ``__repr__``.'''

    def __init__(self, token, role):
        self.token = token
        self.role = role

    def __repr__(self):
        return f"AuthContext(token={{self.token!r}}, role={{self.role!r}})"


class BrokenAuthContext:
    '''An assertion-side object whose ``__repr__`` always fails.

    The error message itself repeats the sensitive marker, covering the
    "exception remark" path in addition to the representation path.
    '''

    def __init__(self, token):
        self.token = token

    def __repr__(self):
        raise RuntimeError(f"repr failed for token {{self.token}}")


def test_normal_repr():
    ctx = AuthContext(SENSITIVE, "admin")
    assert ctx == "expected-value"


def test_broken_repr():
    ctx = BrokenAuthContext(SENSITIVE)
    assert ctx == "expected-value"


def test_exception_note_and_locals():
    ctx = AuthContext(SENSITIVE, "admin")
    try:
        raise ValueError("upstream failure")
    except ValueError:
        exc = AssertionError({PLAIN_DIAGNOSTIC!r})
        exc.add_note(f"note while handling {{ctx!s}}")
        raise exc


def test_plain_boundary_values():
    empty = ""
    missing = None
    assert empty == "x"
    assert missing is not None
"""

BROKEN_REPR_FRAGMENT = (
    "<[RuntimeError('repr failed for token "
    "S3CR3T-AUTH-TOKEN-VALUE') raised in repr()] "
    "BrokenAuthContext object at 0x"
)
NORMAL_REPR_FRAGMENT = "AuthContext(token='S3CR3T-AUTH-TOKEN-VALUE', role='admin')"


def _run_auth_suite(pytester: Pytester, *args: str):
    pytester.makepyfile(**{MODULE_NAME: AUTH_SUITE})
    result = pytester.runpytest(*args)
    result.assert_outcomes(failed=4)
    return result


class TestAuthContextReprVisibility:
    """Reusable acceptance group driven by one pytester-generated suite."""

    @pytest.fixture()
    def verbose_report(self, pytester: Pytester):
        return _run_auth_suite(pytester, "-v", "--showlocals")

    def test_failure_report_paths(self, verbose_report) -> None:
        """The failure report reaches the terminal through every repr path."""
        output = verbose_report.stdout.str()
        verbose_report.stdout.fnmatch_lines(
            [
                "*= FAILURES =*",
                "*_ test_normal_repr _*",
                "*_ test_broken_repr _*",
                "*_ test_exception_note_and_locals _*",
                "*_ test_plain_boundary_values _*",
                "*= short test summary info =*",
                f"FAILED {MODULE_NAME}.py::test_normal_repr*",
                f"FAILED {MODULE_NAME}.py::test_broken_repr*",
                f"FAILED {MODULE_NAME}.py::test_exception_note_and_locals*",
                f"FAILED {MODULE_NAME}.py::test_plain_boundary_values*",
                "*= 4 failed in*",
            ]
        )

        # Working representation: explanation plus locals block.
        assert (
            f"E       AssertionError: assert {NORMAL_REPR_FRAGMENT} "
            "== 'expected-value'"
        ) in output
        assert f"ctx        = {NORMAL_REPR_FRAGMENT}" in output

        # Failing representation: saferepr placeholder in explanation and
        # locals, with type name and repr-failure framing preserved.
        assert output.count(BROKEN_REPR_FRAGMENT) == 2
        assert "RuntimeError('repr failed for token" in output
        assert "BrokenAuthContext" in output

        # Exception note (PEP-678) path keeps the same marker visibility.
        assert f"E           note while handling {NORMAL_REPR_FRAGMENT}" in output

        # One visibility rule across repr / note / locals. The seven rendered
        # markers are: normal-repr explanation + locals; broken-repr
        # explanation + locals; and the chained-note test's two frame locals
        # plus its note line.
        assert output.count(SENSITIVE_MARKER) == 7

    def test_public_record_is_preserved(self, verbose_report) -> None:
        """Assertion type, file location and boundary values stay public."""
        output = verbose_report.stdout.str()

        # Exception types, including the chained upstream error.
        assert "E       AssertionError:" in output
        assert "E           ValueError: upstream failure" in output

        # Public crash locations point at the generated module, never at an
        # object address-only placeholder.
        assert f"{MODULE_NAME}.py:" in output
        assert "AssertionError" in output

        # Ordinary boundary values remain visible in diff and locals.
        assert "E       AssertionError: assert '' == 'x'" in output
        assert "empty      = ''" in output
        assert "missing    = None" in output

    def test_locals_detail_report(self, verbose_report) -> None:
        """The --showlocals detail mirrors the same per-path visibility."""
        output = verbose_report.stdout.str()

        # Working repr: one explanation, one note and three locals blocks
        # (the chained-note test renders locals for both traceback frames).
        assert output.count(NORMAL_REPR_FRAGMENT) == 5
        # Failing repr: the saferepr placeholder appears in explanation and
        # locals, never a raw traceback from the broken __repr__. Substring
        # checks are used on purpose: the placeholder contains "[" / "]",
        # which fnmatch would interpret as character-class wildcards.
        assert output.count("BrokenAuthContext object at 0x") == 2
        assert (
            "ctx        = <[RuntimeError('repr failed for token "
            f"{SENSITIVE_MARKER}') raised in repr()] BrokenAuthContext "
            "object at 0x"
        ) in output
        verbose_report.stdout.fnmatch_lines(
            [
                "ctx        = AuthContext(token=*",
                "exc        = AssertionError('plain string diagnostic')",
                "empty      = ''",
                "missing    = None",
            ]
        )

    def test_explanation_only_without_showlocals(self, pytester: Pytester) -> None:
        """Explanation and note paths alone keep consistent visibility."""
        result = _run_auth_suite(pytester, "-v")
        output = result.stdout.str()

        assert (
            f"E       AssertionError: assert {NORMAL_REPR_FRAGMENT} "
            "== 'expected-value'"
        ) in output
        assert BROKEN_REPR_FRAGMENT in output
        assert f"E           note while handling {NORMAL_REPR_FRAGMENT}" in output

        # No locals block is printed, so no "name = " rendering exists and the
        # marker only surfaces through the two explanation lines and the note.
        assert "ctx        =" not in output
        assert output.count(SENSITIVE_MARKER) == 3

    def test_repr_failure_never_crashes_reporting(self, pytester: Pytester) -> None:
        """A raising __repr__ degrades to the placeholder, not INTERNALERROR."""
        result = _run_auth_suite(pytester, "--tb=short", "--showlocals")
        output = result.stdout.str()
        assert "INTERNALERROR" not in output
        assert "raised in repr()" in output
        assert SENSITIVE_MARKER in output

    def test_plain_string_diagnostics_remain_usable(self, pytester: Pytester) -> None:
        """Regular string messages and diffs keep working beside tokens."""
        pytester.makepyfile(
            test_plain=f"""
def test_plain_message():
    assert {{1: 2}} == {{1: 3}}, {PLAIN_DIAGNOSTIC!r}


def test_token_in_plain_string():
    marker = {SENSITIVE_MARKER!r}
    assert marker == "other"
"""
        )
        result = pytester.runpytest("--showlocals")
        result.assert_outcomes(failed=2)
        result.stdout.fnmatch_lines(
            [
                f"*AssertionError: {PLAIN_DIAGNOSTIC}*",
                "*Differing items:*",
                "*{1: 2} != {1: 3}*",
                "*assert 'S3CR3T-AUTH-TOKEN-VALUE' == 'other'*",
                "*marker     = 'S3CR3T-AUTH-TOKEN-VALUE'*",
            ]
        )
