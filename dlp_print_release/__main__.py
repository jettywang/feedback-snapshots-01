"""Entry point: rebuild the comparison pair and run the package verification.

Usage from the repository root:

    .venv/bin/python -m dlp_print_release
"""

from .builder import build_all
from .verify import main as verify_main


def main() -> int:
    build_all()
    return verify_main(["--rebuild"])


if __name__ == "__main__":
    raise SystemExit(main())
