"""Self-check for the half-close drill results."""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> None:
    expected = {
        "cancel-before-handoff": (0, 1, False),
        "cancel-after-handoff": (1, 1, True),
        "failed-end-request": (0, 0, False),
    }
    for backend in ("asyncio", "trio"):
        for kind in ("byte", "object"):
            rows = json.loads((HERE / "results" / f"{backend}-{kind}.json").read_text())
            for row in rows:
                first, second, delivered = expected[row["case"]]
                assert row["eof_after_first"] == first, row
                assert row["eof_after_second"] == second, row
                assert row["send_eof_delivered"] is delivered, row
                assert row["acks"] == ["accept-1"], row
                assert row["receive_after_queue"] == "end-of-stream", row

    print("half-close drill results match the expected contract")


if __name__ == "__main__":
    main()
