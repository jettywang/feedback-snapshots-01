"""Demonstrate the keyboard-link budget convention on the acceptance scenario.

Run from the repository root with the project environment::

    .venv/bin/python scripts/keyboard_link_budget_demo.py

It renders the same notification through the page and inline channels, tries
both local-rule registration orders, prints the real focus order and retained
source positions, and shows that a token-count-only surrogate violates the
contract that the regression suite enforces.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tests.test_keyboard_link_budget import (  # noqa: E402
    EXT_ORDER_DECOR_FIRST,
    EXT_ORDER_TEXTIFY_FIRST,
    NOTIFICATION_MD,
    TokenCountBudgetStub,
    assert_flagship_contract,
    render_flagship,
)


def print_result(title: str, result: object) -> None:
    summary = result.summary()  # type: ignore[attr-defined]
    print(f"\n### {title}")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def main() -> int:
    print("Notification source lines:")
    for number, line in enumerate(NOTIFICATION_MD.splitlines(), start=1):
        print(f"{number:2d}| {line}")

    page_a = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="page")
    page_b = render_flagship(EXT_ORDER_DECOR_FIRST, channel="page")
    inline_a = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="inline")
    inline_b = render_flagship(EXT_ORDER_DECOR_FIRST, channel="inline")

    assert_flagship_contract(page_a, channel="page")
    assert_flagship_contract(page_b, channel="page")
    assert_flagship_contract(inline_a, channel="inline")
    assert_flagship_contract(inline_b, channel="inline")
    print("\n[ok] flagship contract passes for page/inline x both rule orders")

    print_result("page render, rules: textify -> decorative", page_a)
    print_result("inline render, rules: textify -> decorative", inline_a)

    print("\n### registration-order swap comparison (page)")
    print("html identical:", page_a.html == page_b.html)
    print("focus order identical:", page_a.focus_refs == page_b.focus_refs)
    positions_a = page_a.source_positions()
    positions_b = page_b.source_positions()
    print(
        "retained positions identical:",
        {r: (p.line, p.list_path) for r, p in positions_a.items() if p}
        == {r: (p.line, p.list_path) for r, p in positions_b.items() if p},
    )

    stub = TokenCountBudgetStub(2).render(NOTIFICATION_MD, EXT_ORDER_TEXTIFY_FIRST)
    print("\n### token-count stub")
    print("stub final focus refs:", stub.focus_refs)
    try:
        assert_flagship_contract(stub, channel="page")
    except AssertionError as error:
        print("[caught] token-count stub fails the regression contract:")
        print(f"  {error}")
    else:
        print("[ERROR] token-count stub unexpectedly passed the contract")
        return 1

    print("\n[done] convention demonstration complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
