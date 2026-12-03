"""
Regression tests for causal attribution across nested task group exception trees.

When one task in an AnyIO task group fails, the group cancels the remaining
tasks. If a sibling task's cancellation cleanup then fails with the *same*
exception category as the original failure, the caller still receives a single
nested exception tree. The tests in this module pin, on every backend exercised
by the anyio pytest plugin (asyncio, asyncio with the eager task factory and
Trio):

* the exact nesting of the measured exception tree and the task branch each leaf
  belongs to;
* the observable phase/exit ordering fixed by controlled events;
* the result of splitting the tree by exception type, including that a
  category-only merge hides the primary-failure -> cancellation -> cleanup-failure
  chain;
* that a timeout handled inside an inner cancel scope never reaches the outer
  exception tree;
* that the original exception group is preserved for the existing catching and
  debugging entry points (``except*`` and ``pytest.RaisesGroup``).

The fixture uses only public AnyIO APIs and synchronization primitives; timing is
fixed with events rather than sleeps.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from anyio import (
    CancelScope,
    Event,
    TaskHandle,
    create_task_group,
    fail_after,
    get_cancelled_exc_class,
    move_on_after,
)
from anyio.lowlevel import checkpoint

if TYPE_CHECKING:
    from anyio.abc import TaskGroup

SAME_KIND_CATEGORY = "CausalKindError"

# Task codenames used by the fixture and by the public duty excerpt.
PRIMARY_CODENAME = "P-ORIGIN"
BRANCH_CODENAME = "B-BRANCH"
CLEANUP_CODENAME = "C-CLEAN"
TIMEOUT_CODENAME = "T-TIMEOUT"

PRIMARY_PHASE = "original-failure"
CLEANUP_PHASE = "cancel-cleanup"
TIMEOUT_PHASE = "timeout-contained"


class CausalKindError(Exception):
    """
    The shared error category.

    Both the original failure (raised by ``P-ORIGIN``) and the cancellation
    triggered cleanup failure (raised by ``C-CLEAN``) use this exact type, so a
    split or merge by type alone cannot tell them apart. The codename and phase
    fields are the public attribution data carried alongside the private message.
    """

    def __init__(self, codename: str, phase: str, detail: str) -> None:
        super().__init__(f"{codename} {phase}: {detail}")
        self.codename = codename
        self.phase = phase


@dataclass(frozen=True)
class PhaseEvent:
    """One ordered observation from the fixture's phase/exit log."""

    seq: int
    codename: str
    phase: str
    category: str = "-"


@dataclass(frozen=True)
class DutyRecord:
    """
    A public record projected from one leaf of the measured exception tree.

    Only the approved public fields are kept: task codename, phase, category and
    the tree path/branch that proves which task branch produced the leaf.
    """

    codename: str
    phase: str
    category: str
    path: tuple[int, ...]
    branch: str


def walk_leaves(
    group: BaseException, path: tuple[int, ...] = ()
) -> Iterator[tuple[tuple[int, ...], BaseException]]:
    """Yield ``(tree_path, leaf_exception)`` pairs for every non-group leaf."""

    if isinstance(group, BaseExceptionGroup):
        for index, child in enumerate(group.exceptions):
            yield from walk_leaves(child, (*path, index))
    else:
        yield path, group


def format_exception_tree(exc: BaseException, depth: int = 0) -> str:
    """Render the original exception tree for debugging entries."""

    indent = "  " * depth
    if isinstance(exc, BaseExceptionGroup):
        header = f"{indent}{type(exc).__name__}({exc.message!r})"
        child_lines = [
            format_exception_tree(child, depth + 1) for child in exc.exceptions
        ]
        return "\n".join([header, *child_lines])

    codename = getattr(exc, "codename", None)
    phase = getattr(exc, "phase", None)
    return (
        f"{indent}{type(exc).__name__}: {exc} [codename={codename!r}, phase={phase!r}]"
    )


def build_duty_records(group: BaseExceptionGroup[Any]) -> list[DutyRecord]:
    """
    Project the measured tree into public duty records.

    A leaf directly under the outer group is its own task branch
    (``P-ORIGIN`` at path ``(0,)``). A leaf below the top-level nested group
    belongs to the branch task that owns the inner task group (``B-BRANCH``);
    in this fixture that is ``C-CLEAN`` at path ``(1, 0)``.
    """

    records: list[DutyRecord] = []
    for path, exc in walk_leaves(group):
        codename = getattr(exc, "codename", None)
        phase = getattr(exc, "phase", None)
        assert isinstance(codename, str)
        assert isinstance(phase, str)

        if len(path) == 1:
            branch = codename
        else:
            branch = BRANCH_CODENAME

        records.append(
            DutyRecord(
                codename=codename,
                phase=phase,
                category=type(exc).__name__,
                path=path,
                branch=branch,
            )
        )

    return records


def format_duty_summary(
    records: Sequence[DutyRecord], log: Sequence[PhaseEvent]
) -> str:
    """
    Render the public duty excerpt from projected tree records and the phase log.

    The excerpt only names task codenames, phases and categories (plus tree
    paths/branches). Private exception detail strings are never included; the
    original exception group stays available for the debug entry points.
    """

    record_lines = [
        f"- codename={record.codename} phase={record.phase} "
        f"category={record.category} branch={record.branch} path={record.path}"
        for record in records
    ]
    lines = [
        "Duty excerpt (public fields only: codename / phase / category)",
        *record_lines,
    ]

    category_counts: dict[str, int] = {}
    for record in records:
        category_counts[record.category] = category_counts.get(record.category, 0) + 1

    lines.append(f"category-only merge counts: {dict(sorted(category_counts.items()))}")

    timeout_lines = [
        f"- self-handled timeout excluded from tree: codename={event.codename} "
        f"phase={event.phase} category={event.category}"
        for event in log
        if event.phase == TIMEOUT_PHASE
    ]
    lines.extend(timeout_lines)

    lines.append(
        "merge-miss: merging the two "
        f"{SAME_KIND_CATEGORY} leaves by category reports two peer failures and "
        f"erases the {PRIMARY_CODENAME} {PRIMARY_PHASE} -> cancellation -> "
        f"{CLEANUP_CODENAME} {CLEANUP_PHASE} chain inside {BRANCH_CODENAME}'s inner group"
    )
    return "\n".join(lines)


def assert_ordered_phases(
    log: Sequence[PhaseEvent], keys: Sequence[tuple[str, str]]
) -> None:
    """Assert that the given ``(codename, phase)`` markers occur in this order."""

    positions: list[int] = []
    for codename, phase in keys:
        matches = [
            index
            for index, event in enumerate(log)
            if event.codename == codename and event.phase == phase
        ]
        assert matches, f"phase {codename}/{phase} not observed in log: {log!r}"
        positions.append(matches[0])

    assert positions == sorted(positions), f"phases out of order: {keys}\nlog: {log!r}"


async def run_causal_scenario(
    log: list[PhaseEvent],
    handles: dict[str, TaskHandle[Any]] | None = None,
) -> None:
    """
    Run the two-layer task group fixture and append phase events to ``log``.

    Layout::

        caller
        └── outer TaskGroup
            ├── P-ORIGIN ............ raises CausalKindError (original failure)
            └── B-BRANCH ........... owns the inner TaskGroup
                ├── C-CLEAN ........ parked on a gate; cancelled by the outer
                │                     failure, then raises the same
                │                     CausalKindError from a shielded cleanup
                └── T-TIMEOUT ...... its own move_on_after(0) scope handles the
                                      timeout; the task exits cleanly

    Controlled events pin the sequence: ``C-CLEAN`` is parked and ``T-TIMEOUT``
    has handled its timeout before ``P-ORIGIN`` is allowed to fail.
    """

    sequence = 0

    def record(codename: str, phase: str, category: str = "-") -> None:
        nonlocal sequence
        sequence += 1
        log.append(PhaseEvent(sequence, codename, phase, category))

    def remember(codename: str, handle: TaskHandle[Any]) -> None:
        if handles is not None:
            handles[codename] = handle

    cleanup_armed = Event()
    timeout_finished = Event()
    cleanup_gate = Event()
    timeout_park = Event()

    async def primary_task() -> None:
        try:
            record(PRIMARY_CODENAME, "start")
            await cleanup_armed.wait()
            await timeout_finished.wait()
            await checkpoint()
            record(PRIMARY_CODENAME, PRIMARY_PHASE, SAME_KIND_CATEGORY)
            raise CausalKindError(
                PRIMARY_CODENAME,
                PRIMARY_PHASE,
                "private detail: the primary task failed first",
            )
        finally:
            record(PRIMARY_CODENAME, "exit")

    async def cleanup_task() -> None:
        record(CLEANUP_CODENAME, "start")
        cleanup_armed.set()
        try:
            try:
                record(CLEANUP_CODENAME, "parked-on-gate")
                await cleanup_gate.wait()
            finally:
                # The outer group's cancellation reaches this task while it is
                # parked. Run the compensation inside a shielded scope so the
                # cleanup itself can finish and report its own failure.
                record(CLEANUP_CODENAME, CLEANUP_PHASE, SAME_KIND_CATEGORY)
                with CancelScope(shield=True):
                    await checkpoint()
                    record(CLEANUP_CODENAME, "cleanup-failure", SAME_KIND_CATEGORY)
                    raise CausalKindError(
                        CLEANUP_CODENAME,
                        CLEANUP_PHASE,
                        "private detail: cancellation cleanup failed identically",
                    )
        finally:
            record(CLEANUP_CODENAME, "exit")

    async def timeout_task() -> None:
        record(TIMEOUT_CODENAME, "start")
        with move_on_after(0) as timeout_scope:
            await timeout_park.wait()

        assert timeout_scope.cancelled_caught
        record(TIMEOUT_CODENAME, TIMEOUT_PHASE, "MoveOnAfterTimeout")
        timeout_finished.set()
        record(TIMEOUT_CODENAME, "exit-clean")

    async def branch_task() -> None:
        record(BRANCH_CODENAME, "enter-inner-group")
        try:
            inner_group: TaskGroup = create_task_group()
            async with inner_group:
                remember(
                    CLEANUP_CODENAME,
                    inner_group.start_soon(cleanup_task, name=CLEANUP_CODENAME),
                )
                remember(
                    TIMEOUT_CODENAME,
                    inner_group.start_soon(timeout_task, name=TIMEOUT_CODENAME),
                )
        finally:
            record(BRANCH_CODENAME, "exit-branch")

    outer_group: TaskGroup = create_task_group()
    async with outer_group:
        remember(
            PRIMARY_CODENAME,
            outer_group.start_soon(primary_task, name=PRIMARY_CODENAME),
        )
        remember(
            BRANCH_CODENAME,
            outer_group.start_soon(branch_task, name=BRANCH_CODENAME),
        )


async def test_nested_group_tree_attributes_each_leaf_to_its_branch() -> None:
    """The measured tree has two same-category leaves at different branches."""

    log: list[PhaseEvent] = []
    handles: dict[str, TaskHandle[Any]] = {}

    with pytest.raises(ExceptionGroup) as exc_info:
        await run_causal_scenario(log, handles)

    group = exc_info.value
    assert isinstance(group, ExceptionGroup)
    assert len(group.exceptions) == 2

    original_leaf = group.exceptions[0]
    branch_group = group.exceptions[1]

    assert isinstance(original_leaf, CausalKindError)
    assert original_leaf.codename == PRIMARY_CODENAME
    assert original_leaf.phase == PRIMARY_PHASE

    assert isinstance(branch_group, ExceptionGroup)
    # Both nesting levels are AnyIO task groups backed by the same backend
    # mechanism, so their group messages match on each backend.
    assert branch_group.message == group.message
    assert len(branch_group.exceptions) == 1

    cleanup_leaf = branch_group.exceptions[0]
    assert isinstance(cleanup_leaf, CausalKindError)
    assert cleanup_leaf.codename == CLEANUP_CODENAME
    assert cleanup_leaf.phase == CLEANUP_PHASE

    # Same category, but two distinct exception instances from different tasks.
    assert type(original_leaf) is type(cleanup_leaf) is CausalKindError
    assert original_leaf is not cleanup_leaf

    # Identity checks tie every leaf to the handle of the task that raised it.
    assert handles[PRIMARY_CODENAME].exception is original_leaf
    assert handles[CLEANUP_CODENAME].exception is cleanup_leaf
    assert handles[TIMEOUT_CODENAME].status == TaskHandle.Status.FINISHED

    # The branch task B-BRANCH failed with the group produced by its inner task
    # group, and that group carries the same cleanup leaf as the caller tree.
    # On asyncio the wrapper object is identical to the caller tree's nested
    # node; on Trio the cancel-scope exit normalizes exception groups through
    # split/derive, so the wrapper may be a fresh object while the leaf itself
    # is the exact exception raised by C-CLEAN.
    branch_handle_exc = handles[BRANCH_CODENAME].exception
    assert isinstance(branch_handle_exc, ExceptionGroup)
    assert branch_handle_exc.exceptions[0] is cleanup_leaf
    assert branch_group.exceptions[0] is branch_handle_exc.exceptions[0]

    # The cleanup failure is chained to the cancellation delivered by the
    # original failure (backend-specific cancellation exception class).
    assert isinstance(cleanup_leaf.__context__, get_cancelled_exc_class())

    leaves = list(walk_leaves(group))
    assert [getattr(exc, "codename", None) for _, exc in leaves] == [
        PRIMARY_CODENAME,
        CLEANUP_CODENAME,
    ]
    assert all(
        not isinstance(exc, (get_cancelled_exc_class(), TimeoutError))
        for _, exc in leaves
    )

    # Controlled timing: the inner timeout is contained first, the original
    # failure precedes the cancellation cleanup failure, and the owning branch
    # exits last while carrying the nested group.
    assert_ordered_phases(
        log,
        [
            (TIMEOUT_CODENAME, TIMEOUT_PHASE),
            (TIMEOUT_CODENAME, "exit-clean"),
            (PRIMARY_CODENAME, PRIMARY_PHASE),
            (PRIMARY_CODENAME, "exit"),
            (CLEANUP_CODENAME, CLEANUP_PHASE),
            (CLEANUP_CODENAME, "cleanup-failure"),
            (CLEANUP_CODENAME, "exit"),
            (BRANCH_CODENAME, "exit-branch"),
        ],
    )


async def test_type_split_keeps_branch_paths_for_same_category() -> None:
    """Splitting by the shared type returns both leaves with their branch paths."""

    log: list[PhaseEvent] = []
    with pytest.raises(ExceptionGroup) as exc_info:
        await run_causal_scenario(log)

    group = exc_info.value

    same_kind, unmatched = group.split(CausalKindError)
    assert unmatched is None
    assert same_kind is not None
    assert [(path, exc.codename) for path, exc in walk_leaves(same_kind)] == [
        ((0,), PRIMARY_CODENAME),
        ((1, 0), CLEANUP_CODENAME),
    ]

    # The split match preserves the nested branch group around the cleanup leaf.
    split_branch = same_kind.exceptions[1]
    assert isinstance(split_branch, ExceptionGroup)
    assert isinstance(split_branch.exceptions[0], CausalKindError)

    # A type absent from the tree splits to (None, derived remainder).
    timeout_matches, timeout_remainder = group.split(TimeoutError)
    assert timeout_matches is None
    assert timeout_remainder is not None
    assert [
        getattr(exc, "codename", None) for _, exc in walk_leaves(timeout_remainder)
    ] == [PRIMARY_CODENAME, CLEANUP_CODENAME]

    # A naive category-only merge groups the two same-type leaves together and
    # cannot distinguish the primary failure from the cancellation cleanup.
    records = build_duty_records(group)
    merged_by_category: dict[str, list[DutyRecord]] = {}
    for record in records:
        merged_by_category.setdefault(record.category, []).append(record)

    merged = merged_by_category[SAME_KIND_CATEGORY]
    assert [record.phase for record in merged] == [PRIMARY_PHASE, CLEANUP_PHASE]
    assert [record.branch for record in merged] == [PRIMARY_CODENAME, BRANCH_CODENAME]
    assert [record.path for record in merged] == [(0,), (1, 0)]


async def test_except_star_caller_receives_both_branches() -> None:
    """The language-level ``except*`` split routes both same-kind leaves to one handler."""

    log: list[PhaseEvent] = []
    matched_codenames: list[str] = []

    try:
        await run_causal_scenario(log)
    except* CausalKindError as matched_group:
        matched_codenames = [
            exc.codename
            for _, exc in walk_leaves(matched_group)
            if isinstance(exc, CausalKindError)
        ]

    assert matched_codenames == [PRIMARY_CODENAME, CLEANUP_CODENAME]
    assert_ordered_phases(
        log,
        [
            (PRIMARY_CODENAME, PRIMARY_PHASE),
            (CLEANUP_CODENAME, CLEANUP_PHASE),
        ],
    )


async def test_pytest_raises_group_matches_nested_branch_tree() -> None:
    """The preserved original group still works with the existing debug matcher."""

    log: list[PhaseEvent] = []
    with pytest.RaisesGroup(
        pytest.RaisesExc(
            CausalKindError,
            check=lambda exc: getattr(exc, "codename", None) == PRIMARY_CODENAME,
        ),
        pytest.RaisesGroup(
            pytest.RaisesExc(
                CausalKindError,
                check=lambda exc: getattr(exc, "codename", None) == CLEANUP_CODENAME,
            )
        ),
    ):
        await run_causal_scenario(log)


async def test_inner_timeout_handled_by_inner_scope_never_reaches_caller() -> None:
    """A timeout caught inside the nested branch leaves both task groups successful."""

    handled: list[str] = []
    parked = Event()

    async def timeout_worker() -> None:
        try:
            with fail_after(0):
                await parked.wait()
        except TimeoutError:
            handled.append(TIMEOUT_CODENAME)
        else:
            pytest.fail("fail_after(0) was expected to raise TimeoutError")

    async def branch_task() -> None:
        async with create_task_group() as inner_group:
            inner_group.start_soon(timeout_worker, name=TIMEOUT_CODENAME)

    async with create_task_group() as outer_group:
        outer_group.start_soon(branch_task, name=BRANCH_CODENAME)

    assert handled == [TIMEOUT_CODENAME]


async def test_duty_summary_is_generated_from_measured_tree() -> None:
    """The public excerpt carries only codename/phase/category and states the merge gap."""

    log: list[PhaseEvent] = []
    with pytest.raises(ExceptionGroup) as exc_info:
        await run_causal_scenario(log)

    group = exc_info.value
    records = build_duty_records(group)
    assert records == [
        DutyRecord(
            PRIMARY_CODENAME,
            PRIMARY_PHASE,
            SAME_KIND_CATEGORY,
            (0,),
            PRIMARY_CODENAME,
        ),
        DutyRecord(
            CLEANUP_CODENAME,
            CLEANUP_PHASE,
            SAME_KIND_CATEGORY,
            (1, 0),
            BRANCH_CODENAME,
        ),
    ]

    summary = format_duty_summary(records, log)
    assert (
        f"codename={PRIMARY_CODENAME} phase={PRIMARY_PHASE} "
        f"category={SAME_KIND_CATEGORY} branch={PRIMARY_CODENAME} path=(0,)"
    ) in summary
    assert (
        f"codename={CLEANUP_CODENAME} phase={CLEANUP_PHASE} "
        f"category={SAME_KIND_CATEGORY} branch={BRANCH_CODENAME} path=(1, 0)"
    ) in summary
    assert f"category-only merge counts: {{'{SAME_KIND_CATEGORY}': 2}}" in summary
    assert TIMEOUT_CODENAME in summary and TIMEOUT_PHASE in summary
    assert "private detail: the primary task failed first" not in summary
    assert "private detail: cancellation cleanup failed identically" not in summary
    assert (
        f"erases the {PRIMARY_CODENAME} {PRIMARY_PHASE} -> cancellation -> "
        f"{CLEANUP_CODENAME} {CLEANUP_PHASE} chain inside {BRANCH_CODENAME}'s inner group"
    ) in summary

    # The original group is still the caught object and renders the full tree
    # for the existing debugging entry points.
    tree_text = format_exception_tree(group)
    assert f"{SAME_KIND_CATEGORY}: {PRIMARY_CODENAME} {PRIMARY_PHASE}" in tree_text
    assert f"{SAME_KIND_CATEGORY}: {CLEANUP_CODENAME} {CLEANUP_PHASE}" in tree_text
    assert "private detail" in tree_text
