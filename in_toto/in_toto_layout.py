# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  in_toto_layout.py

<Author>
  in-toto contributors

<Started>
  Nov 30, 2026

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Provides a command line interface to audit a layout and to preview the
  contract changes of a proposed layout against the currently approved one,
  without signing either of them.

  The actual signing gate lives in ``in-toto-sign``: signing a layout audits it
  first and refuses to write when unresolved cross-references remain.

<Return Codes>
  2 if an exception occurred during argument parsing or loading metadata
  1 if the proposed layout may not be signed
  0 if the proposed layout passed the audit
"""

import argparse
import json
import logging
import sys

from in_toto import __version__
from in_toto.common_args import (
    OPTS_TITLE,
    QUIET_ARGS,
    QUIET_KWARGS,
    VERBOSE_ARGS,
    VERBOSE_KWARGS,
    title_case_action_groups,
)
from in_toto.layout_audit import (
    audit_layout,
    build_layout_previews,
    format_audit,
    format_changes,
)
from in_toto.models.metadata import Metadata

# Command line interfaces should use in_toto base logger (c.f. in_toto.log)
LOG = logging.getLogger("in_toto")


def _load_layout(path):
    """Load a Layout payload from a metadata file.

    Arguments:
      path: Path to layout metadata (Metablock or DSSE envelope).

    Raises:
      SystemExit(2): The file cannot be loaded, is not metadata, or does not
          carry a layout.

    Returns:
      The Layout object.
    """
    try:
        metadata = Metadata.load(path)
        layout = metadata.get_payload()

    except Exception as e:  # noqa: BLE001
        LOG.error(
            "The following error occurred while loading '%s': %s", path, e
        )
        sys.exit(2)

    if getattr(layout, "type_", None) != "layout":
        LOG.error("'%s' does not contain a layout.", path)
        sys.exit(2)

    return layout


def _dump_json(data, path):
    """Write data as JSON to path (or stdout when path is '-')."""
    text = json.dumps(data, indent=1, sort_keys=True)

    if path == "-":
        print(text)

    else:
        with open(path, "w", encoding="utf8") as fp:
            fp.write(text + "\n")
        LOG.info("Wrote layout preview to '%s'.", path)


def _print_audit(layout, heading):
    """Log a human-readable audit for layout."""
    audit = audit_layout(layout)
    print(format_audit(audit, heading), file=sys.stderr)
    return audit


def _cmd_audit(args):
    """Audit one layout, optionally against an approved layout."""
    proposed = _load_layout(args.layout)

    if args.approved_layout:
        approved = _load_layout(args.approved_layout)
        preview = build_layout_previews(approved, proposed)
        print(format_changes(preview.changes), file=sys.stderr)
        print("", file=sys.stderr)
        print(
            format_audit(preview.before_audit, "Approved audit"),
            file=sys.stderr,
        )
        print(
            format_audit(preview.after_audit, "Proposed audit"),
            file=sys.stderr,
        )

        if args.json:
            _dump_json(
                {
                    "changes": [c.to_dict() for c in preview.changes],
                    "before": preview.before,
                    "before_audit": preview.before_audit.to_dict(),
                    "after": preview.after,
                    "after_audit": preview.after_audit.to_dict(),
                },
                args.json,
            )

        sys.exit(0 if preview.ok else 1)

    audit = _print_audit(proposed, "Layout audit")
    if args.json:
        _dump_json(audit.to_dict(), args.json)

    sys.exit(0 if audit.ok else 1)


def _cmd_preview(args):
    """Print before/after previews for an approved/proposed layout pair."""
    approved = _load_layout(args.approved)
    proposed = _load_layout(args.proposed)

    preview = build_layout_previews(approved, proposed)

    print(format_changes(preview.changes), file=sys.stderr)
    print("", file=sys.stderr)
    print(format_audit(preview.before_audit, "Approved audit"), file=sys.stderr)
    print(format_audit(preview.after_audit, "Proposed audit"), file=sys.stderr)

    if preview.ok:
        print("Proposed layout may be signed.", file=sys.stderr)
    else:
        print(
            "Proposed layout must not be signed; the approved layout"
            " remains effective.",
            file=sys.stderr,
        )

    if args.json:
        _dump_json(preview.to_dict(), args.json)

    sys.exit(0 if preview.ok else 1)


def create_parser():
    """Create and return configured ArgumentParser instance."""
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="""
in-toto-layout audits a layout after it was edited and before it is signed.
It reports unresolved cross-references between steps, inspections and MATCH
rules, with a precise location for every finding. Old layouts keep loading:
the strict check only runs when it is requested here or by in-toto-sign.

Use 'preview' to compare a proposed layout with the currently approved one.
Both the approved and the proposed payload and audit are included in the
'--json' output, so an automation can present the changing contract to an
administrator. Nothing is signed, and the approved layout is never modified.

It returns 2 if metadata cannot be loaded, 1 if the proposed layout must not
be signed and 0 otherwise.""",
    )

    parser.epilog = f"""EXAMPLE USAGE

Audit one layout and print located findings.

  {parser.prog} audit edited.layout


Compare an edited layout with the approved layout and write both previews.

  {parser.prog} preview root.layout edited.layout --json preview.json


Sign only the complete edit with in-toto-sign (incomplete edits are refused).

  in-toto-sign -f edited.layout -k owner_key \\
      --approved-layout root.layout --preview-json preview.json
"""

    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser(
        "audit",
        help="audit one layout, optionally against an approved layout",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    audit_parser.add_argument(
        "layout",
        metavar="<path>",
        help="path to the layout metadata to audit.",
    )
    audit_parser.add_argument(
        "--approved-layout",
        dest="approved_layout",
        metavar="<path>",
        help=(
            "path to the approved layout. When passed, contract changes and"
            " both audits are reported."
        ),
    )
    audit_parser.add_argument(
        "--json",
        metavar="<path>",
        help=(
            "write the audit (and preview, with '--approved-layout') as JSON"
            " to this path. Use '-' to write to stdout."
        ),
    )
    audit_parser.set_defaults(func=_cmd_audit)

    preview_parser = subparsers.add_parser(
        "preview",
        help="compare approved and proposed layouts without signing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    preview_parser.add_argument(
        "approved",
        metavar="<approved path>",
        help="path to the currently approved layout metadata.",
    )
    preview_parser.add_argument(
        "proposed",
        metavar="<proposed path>",
        help="path to the edited layout metadata.",
    )
    preview_parser.add_argument(
        "--json",
        metavar="<path>",
        help=(
            "write the before/after preview as JSON to this path. Use '-' to"
            " write to stdout."
        ),
    )
    preview_parser.set_defaults(func=_cmd_preview)

    for subparser in (audit_parser, preview_parser):
        verbosity_args = subparser.add_mutually_exclusive_group(required=False)
        verbosity_args.add_argument(*VERBOSE_ARGS, **VERBOSE_KWARGS)
        verbosity_args.add_argument(*QUIET_ARGS, **QUIET_KWARGS)

    parser.add_argument(
        "--version",
        action="version",
        version=f"{parser.prog} {__version__}",
    )

    title_case_action_groups(parser)
    parser._action_groups = [  # noqa: SLF001
        group
        for group in parser._action_groups  # noqa: SLF001
        if group.title in {"Positional Arguments", OPTS_TITLE}
    ]

    return parser


def main():
    """Parse arguments and audit or preview layouts."""
    parser = create_parser()
    args = parser.parse_args()

    LOG.setLevelVerboseOrQuiet(
        getattr(args, "verbose", False), getattr(args, "quiet", False)
    )

    args.func(args)


if __name__ == "__main__":
    main()
