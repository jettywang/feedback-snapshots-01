#!/usr/bin/env python3
"""Check retained byproduct digests in a signed in-toto link.

Re-runs the demo command with the recorded argv, then compares the raw stream
digests stored in the link with digests of the fresh raw output, and verifies
the retained digests against the retained fields.
"""

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <link file>")

    link_path = Path(sys.argv[1])
    data = json.loads(link_path.read_text(encoding="utf8"))
    if "payload" in data:
        payload = json.loads(base64.b64decode(data["payload"]))
    else:
        payload = data["signed"]

    byproducts = payload["byproducts"]
    command = payload["command"]

    fresh = subprocess.run(command, capture_output=True, text=True, check=False)

    ok = True
    for stream in ("stdout", "stderr"):
        expected = byproducts[f"{stream}-digest"]["sha256"]
        actual = sha256(getattr(fresh, stream))
        retained = byproducts[stream]
        retained_expected = byproducts[f"{stream}-retained-digest"]["sha256"]

        print(f"{stream}: raw digest matches re-run: {expected == actual}")
        print(
            f"{stream}: retained digest matches field: "
            f"{retained_expected == sha256(retained)}"
        )
        ok = ok and expected == actual and retained_expected == sha256(retained)

    status = byproducts["return-value"]
    print(f"return-value: recorded={status} re-run={fresh.returncode}")
    ok = ok and status == fresh.returncode

    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
