import argparse
import pathlib
import sys
from importlib.metadata import metadata

from readme_renderer import OUTCOME_MESSAGES, Outcome, render_result


def main(cli_args: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Renders a .md, .rst, or .txt README to HTML",
    )
    parser.add_argument("-p", "--package", help="Get README from package metadata",
                        action="store_true")
    parser.add_argument("-f", "--format", choices=["md", "rst", "txt"],
                        help="README format (inferred from input file name or package)")
    parser.add_argument('input', help="Input README file or package name")
    parser.add_argument('-o', '--output', help="Output file (default: stdout)",
                        default='-')
    args = parser.parse_args(cli_args)

    content_format = args.format
    source: str
    if args.package:
        message = metadata(args.input)
        source = message.get_payload()  # type: ignore[attr-defined] # noqa: E501,RUF100 https://peps.python.org/pep-0566/

        # Infer the format of the description from package metadata.
        if not content_format:
            content_type = message.get("Description-Content-Type", "text/x-rst")
            if content_type == "text/x-rst":
                content_format = "rst"
            elif content_type == "text/markdown":
                content_format = "md"
            elif content_type == "text/plain":
                content_format = "txt"
            else:
                raise ValueError(f"invalid content type {content_type} for package "
                                 "`long_description`")
    else:
        filename = pathlib.Path(args.input)
        content_format = content_format or filename.suffix.lstrip(".")
        with filename.open(encoding="utf-8") as fp:
            source = fp.read()

    if content_format not in ("md", "rst", "txt"):
        raise ValueError(f"invalid README format: {content_format} (expected `md`, "
                         "`rst`, or `txt`)")

    # The structured verdict is the single source of truth for the CLI exit
    # status; it agrees with the library ``RenderResult.ok`` for the same input.
    result = render_result(source, format=content_format, stream=sys.stderr)

    if not result.ok:
        reason = OUTCOME_MESSAGES.get(Outcome(result.outcome), result.message)
        print(
            f"readme_renderer: {result.outcome}: {reason}",
            file=sys.stderr,
        )
        return 1

    if args.output == "-":
        print(result.body, file=sys.stdout)
    else:
        with open(args.output, "w", encoding="utf-8") as fp:
            print(result.body, file=fp)
    return 0


if __name__ == '__main__':
    sys.exit(main())
