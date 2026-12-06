import argparse
import pathlib
import re
import sys
from importlib.metadata import Distribution, PackageNotFoundError, distributions

from readme_renderer.markdown import render as render_md
from readme_renderer.rst import render as render_rst
from readme_renderer.txt import render as render_txt

_CONTENT_TYPES = {
    "text/x-rst": "rst",
    "text/markdown": "md",
    "text/plain": "txt",
}


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _log(message: str) -> None:
    sys.stderr.write(f"readme_renderer: {message}\n")


def _location(dist: Distribution) -> str:
    path = getattr(dist, "_path", None)
    if path is not None:
        return str(path)
    return str(dist.locate_file(""))


def _find_distribution(spec: str) -> Distribution:
    name, sep, version = (part.strip() for part in spec.partition("=="))
    candidates = [
        dist
        for dist in distributions()
        if _normalize_name(dist.metadata["Name"] or "") == _normalize_name(name)
    ]
    if sep:
        candidates = [dist for dist in candidates if dist.version == version]
    if not candidates:
        raise PackageNotFoundError(spec)
    if len(candidates) > 1:
        _log(f"warning: found {len(candidates)} distributions named {name!r}:")
        for dist in candidates:
            _log(f"  {dist.metadata['Name']} {dist.version} at {_location(dist)}")
        _log(
            f"using {candidates[0].metadata['Name']} {candidates[0].version}; "
            f"pass '{name}==<version>' to select a specific distribution"
        )
    return candidates[0]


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
    args = parser.parse_args(cli_args)

    content_format = args.format
    if args.package:
        dist = _find_distribution(args.input)
        message = dist.metadata
        source = message.get_payload()  # type: ignore[attr-defined] # noqa: E501,RUF100 https://peps.python.org/pep-0566/
        _log(
            f"selected distribution: {message['Name']} {dist.version} "
            f"at {_location(dist)}"
        )

        declared = message.get("Description-Content-Type")
        if declared is None:
            _log("declared Description-Content-Type: (missing; "
                 "defaulting to text/x-rst)")
            media_type = "text/x-rst"
        else:
            _log(f"declared Description-Content-Type: {declared}")
            # Strip any media type parameters (e.g. "; charset=UTF-8").
            media_type = declared.split(";", 1)[0].strip().lower()

        # Infer the format of the description from package metadata.
        if content_format:
            _log(
                f"render format: {content_format} (--format override; "
                "preview only, does not validate the declared "
                "Description-Content-Type)"
            )
        else:
            try:
                content_format = _CONTENT_TYPES[media_type]
            except KeyError:
                raise ValueError(f"invalid content type {declared} for package "
                                 "`long_description`") from None
            _log(f"render format: {content_format} (from declared metadata)")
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
        with open(args.output, "w") as fp:
            print(rendered, file=fp)


if __name__ == '__main__':
    main()
