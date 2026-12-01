#!/usr/bin/env python
import argparse
import json
import sys
from collections import defaultdict, deque
from itertools import chain
from pathlib import Path
from typing import Any, DefaultDict, Dict, List

from .pdf import PDF

if len(sys.argv) == 1:
    sys.argv.append("--help")


def parse_page_spec(p_str: str) -> List[int]:
    if "-" in p_str:
        start, end = map(int, p_str.split("-"))
        return list(range(start, end + 1))
    else:
        return [int(p_str)]


def parse_args(args_raw: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser("pdfplumber")

    parser.add_argument("infile", nargs="?", type=argparse.FileType("rb"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--structure",
        help="Write the structure tree as JSON.  "
        "All other arguments except --pages, --laparams, and --indent will be ignored",
        action="store_true",
    )
    group.add_argument(
        "--structure-text",
        help="Write the structure tree as JSON including text contents.  "
        "All other arguments except --pages, --laparams, and --indent will be ignored",
        action="store_true",
    )

    parser.add_argument("--format", choices=["csv", "json", "text"], default="csv")

    parser.add_argument("--types", nargs="+")

    parser.add_argument(
        "--include-attrs",
        nargs="+",
        help="Include *only* these object attributes in output.",
    )

    parser.add_argument(
        "--exclude-attrs",
        nargs="+",
        help="Exclude these object attributes from output.",
    )

    parser.add_argument("--laparams", type=json.loads)

    parser.add_argument("--precision", type=int)

    parser.add_argument("--pages", nargs="+", type=parse_page_spec)

    parser.add_argument(
        "--indent", type=int, help="Indent level for JSON pretty-printing."
    )

    parser.add_argument(
        "--profile",
        choices=["public", "internal"],
        default=None,
        help=(
            "Use the source-scoped shared export contract. 'public' emits "
            "only announcement text and page structure using the exact column "
            "plan of --format (csv or json); 'internal' additionally emits "
            "document metadata and page-level annotations plus the full "
            "processing diagnostics. Without --profile the legacy object "
            "dump (to_csv/to_json) is used unchanged."
        ),
    )

    parser.add_argument(
        "--report",
        type=str,
        default=None,
        help=(
            "With --profile, write the processing report (source decisions "
            "and page-locatable diagnostics) as JSON to this path."
        ),
    )

    parser.add_argument(
        "--out",
        type=str,
        default=None,
        help="Write the export to this file instead of standard output.",
    )

    args = parser.parse_args(args_raw)
    if args.pages is not None:
        args.pages = list(chain(*args.pages))
    if args.profile is not None and (args.structure or args.structure_text):
        parser.error("--profile cannot be combined with --structure/--structure-text")
    if args.profile is not None and args.format == "text":
        parser.error("--profile requires --format csv or --format json")
    if args.report is not None and args.profile is None:
        parser.error("--report requires --profile")
    return args


def add_text_to_mcids(pdf: PDF, data: List[Dict[str, Any]]) -> None:
    page_contents: DefaultDict[int, Any] = defaultdict(lambda: defaultdict(str))
    for page in pdf.pages:
        text_contents = page_contents[page.page_number]
        for c in page.chars:
            mcid = c.get("mcid")
            if mcid is None:
                continue
            text_contents[mcid] += c["text"]
    d = deque(data)
    while d:
        el = d.popleft()
        if "children" in el:
            d.extend(el["children"])
        pageno = el.get("page_number")
        if pageno is None:
            continue
        text_contents = page_contents[pageno]
        if "mcids" in el:
            el["text"] = [text_contents[mcid] for mcid in el["mcids"]]


def main(args_raw: List[str] = sys.argv[1:]) -> None:
    args = parse_args(args_raw)

    with PDF.open(args.infile, pages=args.pages, laparams=args.laparams) as pdf:
        if getattr(pdf, "path", None) is None:
            infile_name = getattr(args.infile, "name", None)
            if isinstance(infile_name, str) and infile_name != "<stdin>":
                candidate = Path(infile_name)
                if candidate.exists():
                    pdf.path = candidate

        if args.profile is not None:
            from .export import shared_export

            bundle = shared_export(pdf, profile=args.profile, fmt=args.format)
            output = bundle.render()
            if args.out:
                Path(args.out).write_text(output, encoding="utf-8")
            else:
                sys.stdout.write(output)
                if args.format == "json":
                    sys.stdout.write("\n")
            if args.report:
                Path(args.report).write_text(
                    json.dumps(bundle.report, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            return

        if args.structure:
            print(json.dumps(pdf.structure_tree, indent=args.indent))
        elif args.structure_text:
            tree = pdf.structure_tree
            add_text_to_mcids(pdf, tree)
            print(json.dumps(tree, indent=args.indent, ensure_ascii=False))
        elif args.format == "csv":
            pdf.to_csv(
                sys.stdout,
                args.types,
                precision=args.precision,
                include_attrs=args.include_attrs,
                exclude_attrs=args.exclude_attrs,
            )
        elif args.format == "text":
            for page in pdf.pages:
                print(page.extract_text(layout=True))
        else:
            pdf.to_json(
                sys.stdout,
                args.types,
                precision=args.precision,
                include_attrs=args.include_attrs,
                exclude_attrs=args.exclude_attrs,
                indent=args.indent,
            )


if __name__ == "__main__":
    main()
