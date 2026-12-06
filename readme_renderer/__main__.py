import argparse
import pathlib
import sys
from importlib.metadata import metadata

from readme_renderer.markdown import render as render_md
from readme_renderer.output import (
    OutputConflictError,
    OutputError,
    PreparedOutput,
    commit_output,
    normalize_version,
    snapshot_output,
)
from readme_renderer.rst import render as render_rst
from readme_renderer.txt import render as render_txt


def main(cli_args: list[str] | None = None) -> None:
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
    parser.add_argument(
        '--expected-version',
        help="Version of the output file this candidate was prepared to "
             "replace: a sha256 digest, 'sha256:<digest>', or 'absent' for a "
             "new file. Defaults to the version observed before rendering.",
    )
    args = parser.parse_args(cli_args)

    prepared: PreparedOutput | None = None
    if args.output != "-":
        try:
            prepared = _prepare_output(pathlib.Path(args.output),
                                       args.expected_version)
        except OutputError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
    elif args.expected_version is not None:
        parser.error("--expected-version requires a file output")
    content_format = args.format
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
        with filename.open() as fp:
            source = fp.read()

    if content_format == "md":
        rendered = render_md(source, stream=sys.stderr)
    elif content_format == "rst":
        rendered = render_rst(source, stream=sys.stderr)
    elif content_format == "txt":
        rendered = render_txt(source, stream=sys.stderr)
    else:
        raise ValueError(f"invalid README format: {content_format} (expected `md`, "
                         "`rst`, or `txt`)")
    if rendered is None:
        sys.exit(1)
    if args.output == "-":
        print(rendered, file=sys.stdout)
    else:
        assert prepared is not None
        try:
            commit_output(prepared, rendered)
        except OutputConflictError as exc:
            print(
                f"{exc}; the published preview was kept. "
                "This candidate must be reviewed again before it can replace it.",
                file=sys.stderr,
            )
            sys.exit(1)
        except OutputError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)


def _prepare_output(
    path: pathlib.Path,
    expected_version: str | None,
) -> PreparedOutput:
    if expected_version is not None:
        try:
            version = normalize_version(expected_version)
        except ValueError as exc:
            print(f"error: --expected-version: {exc}", file=sys.stderr)
            sys.exit(1)
        return PreparedOutput(path, version)
    return snapshot_output(path)


if __name__ == '__main__':
    main()
