# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  attemptlib.py

<Author>
  The in-toto contributors

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Attempt-aware link metadata handling.

  Build teams may re-run the same supply chain step with the same signing
  identity, e.g. to retry a failed build. Traditionally, each run overwrites
  the previous ``<STEP-NAME>.<KEYID-PREFIX>.link`` file, losing the history
  of what each run produced. This module provides helpers to

  - name per-attempt link files, keeping the traditional association of
    step name and functionary keyid
    (``<STEP-NAME>.<KEYID-PREFIX>.<ATTEMPT-ID>.link``),

  - explicitly record which attempt has been reviewed and selected for
    release verification
    (``<STEP-NAME>.<KEYID-PREFIX>.link-selection``), instead of guessing,
    e.g. from file modification times, and

  - look up the attempt history of a step, explicitly marking information
    as unknown where the archived history is incomplete.

"""

import glob
import json
import logging
import os

import securesystemslib.exceptions

from in_toto.formats import _check_str
from in_toto.models.link import (
    ATTEMPT_FILENAME_FORMAT,
    FILENAME_FORMAT,
    SELECTION_FILENAME_FORMAT,
)
from in_toto.models.metadata import Metadata

LOG = logging.getLogger(__name__)

SELECTION_TYPE = "link-selection"

# Link payload fields that cannot be reported for an attempt whose link file
# is not (or no longer) available in the archive.
UNKNOWN_LINK_FIELDS = [
    "materials",
    "products",
    "byproducts",
    "command",
    "environment",
]


def _check_attempt_id(attempt_id):
    """Private helper to check that an attempt id is a non-empty, filename
    safe string, as it becomes part of a metadata filename."""
    _check_str(attempt_id)
    if (
        not attempt_id
        or attempt_id in (".", "..")
        or "/" in attempt_id
        or "\\" in attempt_id
        or os.path.basename(attempt_id) != attempt_id
    ):
        raise securesystemslib.exceptions.FormatError(
            f"Invalid attempt id '{attempt_id}': must be a non-empty string"
            " without path separators."
        )


def attempt_filename(step_name, keyid, attempt_id):
    """Return the link filename for a given attempt of a step.

    The filename keeps the traditional association of step name and
    functionary keyid, and adds the caller-chosen attempt identifier.

    """
    _check_attempt_id(attempt_id)
    return ATTEMPT_FILENAME_FORMAT.format(
        step_name=step_name, keyid=keyid, attempt_id=attempt_id
    )


def selection_filename(step_name, keyid):
    """Return the filename of the attempt selection record for a step and
    functionary keyid."""
    return SELECTION_FILENAME_FORMAT.format(step_name=step_name, keyid=keyid)


def record_attempt_selection(step_name, keyid, attempt_id, link_dir_path="."):
    """Explicitly record which attempt of a step is selected, e.g. approved
    for release verification.

    The selection is stored as a small json file next to the link metadata.
    It is only ever created by this explicit caller action, never inferred
    from file modification times or similar heuristics. The selected
    attempt's link file does not need to exist (yet); verification fails
    loudly if a selected attempt is missing when links are loaded.

    Arguments:
      step_name: The name of the step the selection is about.

      keyid: The keyid of the functionary whose attempts are selected
          between.

      attempt_id: The identifier of the selected attempt, as passed to
          ``in_toto_run`` when the attempt was recorded.

      link_dir_path (optional): A path to the directory where link metadata
          is stored. Default is the current working directory.

    Raises:
      securesystemslib.exceptions.FormatError: Passed arguments are
          malformed.

    Returns:
      The path of the written selection file.

    """
    _check_attempt_id(attempt_id)
    selection = {
        "_type": SELECTION_TYPE,
        "step_name": step_name,
        "keyid": keyid,
        "attempt_id": attempt_id,
    }
    path = os.path.join(link_dir_path, selection_filename(step_name, keyid))
    LOG.info(
        "Recording selection of attempt '%s' for step '%s' to '%s'...",
        attempt_id,
        step_name,
        path,
    )
    with open(path, "w", encoding="utf-8") as fp:
        json.dump(selection, fp, indent=2)
        fp.write("\n")

    return path


def load_attempt_selection(step_name, keyid, link_dir_path="."):
    """Return the explicitly selected attempt id for a step and functionary
    keyid, or None if no selection was recorded.

    Raises:
      securesystemslib.exceptions.FormatError: A selection file exists but
          is malformed.

    """
    path = os.path.join(link_dir_path, selection_filename(step_name, keyid))
    try:
        with open(path, encoding="utf-8") as fp:
            selection = json.load(fp)
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as e:
        raise securesystemslib.exceptions.FormatError(
            f"Invalid attempt selection '{path}': not valid json ({e})."
        ) from e

    if (
        not isinstance(selection, dict)
        or selection.get("_type") != SELECTION_TYPE
        or not isinstance(selection.get("attempt_id"), str)
    ):
        raise securesystemslib.exceptions.FormatError(
            f"Invalid attempt selection '{path}': expected a json object of"
            f" type '{SELECTION_TYPE}' with an 'attempt_id' string."
        )

    return selection["attempt_id"]


def resolve_link_filename(step_name, keyid, link_dir_path="."):
    """Return the link filename to use for a step and functionary keyid.

    If the caller explicitly recorded an attempt selection, the selected
    attempt's filename is returned. Otherwise the traditional
    ``<STEP-NAME>.<KEYID-PREFIX>.link`` filename is returned.

    """
    attempt_id = load_attempt_selection(step_name, keyid, link_dir_path)
    if attempt_id is not None:
        return attempt_filename(step_name, keyid, attempt_id)

    return FILENAME_FORMAT.format(step_name=step_name, keyid=keyid)


def list_attempt_history(step_name, keyid, link_dir_path="."):
    """Look up all recorded attempts of a step for a functionary keyid.

    Arguments:
      step_name: The name of the step to look up attempts for.

      keyid: The keyid of the functionary whose attempts are listed.

      link_dir_path (optional): A path to the directory where link metadata
          is stored. Default is the current working directory.

    Returns:
      A dictionary with the step name, the functionary keyid, the explicitly
      selected attempt id (or None), and one entry per recorded attempt,
      e.g.::

          {
            "step_name": "<step name>",
            "keyid": "<functionary keyid>",
            "selected_attempt": "<selected attempt id or None>",
            "attempts": [
              {
                "attempt_id": "<attempt id>",
                "filename": "<attempt link filename>",
                "selected": True | False,
                "available": True,
                "link": {
                  "materials": {...},
                  "products": {...},
                  "byproducts": {...},
                  "command": [...],
                  "environment": {...},
                },
                "unknown": [],
              },
              ...
            ],
          }

      Attempts whose link file is not (or no longer) archived have
      ``available`` set to False, ``link`` set to None, and ``unknown``
      naming each link field that cannot be reported.

    """
    selected = load_attempt_selection(step_name, keyid, link_dir_path)

    keyid_prefix = keyid[:8]
    pattern = os.path.join(
        link_dir_path,
        f"{glob.escape(step_name)}.{glob.escape(keyid_prefix)}.*.link",
    )
    prefix = f"{step_name}.{keyid_prefix}."
    attempt_ids = set()
    for path in glob.glob(pattern):
        filename = os.path.basename(path)
        if filename.startswith(prefix) and filename.endswith(".link"):
            attempt_ids.add(filename[len(prefix) : -len(".link")])

    # The selected attempt is part of the history even if its link file is
    # not (or no longer) archived.
    if selected is not None:
        attempt_ids.add(selected)

    attempts = []
    for attempt_id in sorted(attempt_ids):
        filename = attempt_filename(step_name, keyid, attempt_id)
        entry = {
            "attempt_id": attempt_id,
            "filename": filename,
            "selected": attempt_id == selected,
        }
        try:
            metadata = Metadata.load(os.path.join(link_dir_path, filename))
            link = metadata.get_payload()
            entry["available"] = True
            entry["link"] = {
                field: getattr(link, field, None)
                for field in UNKNOWN_LINK_FIELDS
            }
            entry["unknown"] = []
        except OSError:
            entry["available"] = False
            entry["link"] = None
            entry["unknown"] = list(UNKNOWN_LINK_FIELDS)

        attempts.append(entry)

    return {
        "step_name": step_name,
        "keyid": keyid,
        "selected_attempt": selected,
        "attempts": attempts,
    }
