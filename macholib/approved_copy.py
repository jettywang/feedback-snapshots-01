"""
Approval-gated copying of library dependencies into an application.

The packaging backend copies dependency libraries into an application
bundle (see :class:`macholib.MachOStandalone.MachOStandalone`).  Reviewers
want to sign off on *which* libraries may be brought in before anything
is released, and a source that is legitimately updated after approval
must be detected so the job goes back to review.

The workflow has three steps:

1. :func:`preview` scans the candidate sources and builds a copy
   manifest: the list of libraries, a content hash for each source and
   the target location.
2. :func:`approve` records the reviewer's sign-off.  The approval binds
   the manifest, the candidate source content and the destination.
3. :func:`execute` re-verifies the sources against the approval before
   copying.  When a source has changed the job stops before release:
   the candidate work started so far is kept for inspection and the
   previously approved application stays untouched.  When everything
   matches, the staged candidate is published into the destination.

A job whose sources changed can be re-reviewed by running ``preview``
and ``approve`` again, after which ``execute`` will release.
"""

import hashlib
import json
import os
import shutil

from macholib.util import mergecopy

APPROVAL_VERSION = 1

REPORT_NAME = "job-report.json"


class ApprovalError(Exception):
    """Base class for errors in the approval workflow."""


class ApprovalMissing(ApprovalError):
    """Raised when executing a job that has no recorded approval."""


class DestinationMismatch(ApprovalError):
    """Raised when the release destination differs from the approved one."""


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def preview(sources, dest):
    """
    Build a copy manifest for *sources* released into *dest*.

    Returns a manifest dict binding each source to its target location
    and current content hash.  This is the document a reviewer signs
    off on.
    """
    dest = os.path.abspath(dest)
    entries = []
    targets = set()
    for source in sources:
        source = os.path.abspath(source)
        target = os.path.join(dest, os.path.basename(source))
        if target in targets:
            raise ValueError("duplicate target in manifest: %s" % (target,))
        targets.add(target)
        entries.append(
            {
                "source": source,
                "target": target,
                "sha256": _hash_file(source),
                "size": os.path.getsize(source),
            }
        )
    return {"version": APPROVAL_VERSION, "dest": dest, "entries": entries}


def approve(manifest, approval_path):
    """
    Record the reviewer's approval of *manifest* at *approval_path*.

    The approval binds the copy manifest, the candidate source content
    (hashes) and the target location.
    """
    record = dict(manifest)
    record["approved"] = True
    with open(approval_path, "w") as fp:
        json.dump(record, fp, indent=2, sort_keys=True)
        fp.write("\n")
    return record


def load_approval(approval_path):
    if not os.path.exists(approval_path):
        raise ApprovalMissing("job was never approved: %s" % (approval_path,))
    with open(approval_path) as fp:
        record = json.load(fp)
    if not record.get("approved"):
        raise ApprovalMissing("job was never approved: %s" % (approval_path,))
    return record


class ExecutionResult(object):
    """
    Outcome of :func:`execute`.

    ``released`` is true when the candidate was published into the
    destination.  When a source changed, ``released`` is false,
    ``changed``/``missing`` name the offending sources and
    ``candidate_dir`` holds the work done so far plus a
    ``job-report.json`` for inspection.
    """

    def __init__(self, released, dest, candidate_dir, copied, changed, missing):
        self.released = released
        self.dest = dest
        self.candidate_dir = candidate_dir
        self.copied = copied
        self.changed = changed
        self.missing = missing

    def __repr__(self):
        state = "released" if self.released else "needs-reapproval"
        return "<ExecutionResult %s dest=%r>" % (state, self.dest)


def _publish(candidate_dir, dest):
    """
    Atomically swap the staged candidate tree into *dest*, keeping the
    previous approved application in place until the new one is ready.
    """
    backup = dest + ".previous"
    if os.path.exists(backup):
        shutil.rmtree(backup)
    if os.path.exists(dest):
        os.rename(dest, backup)
    try:
        os.rename(candidate_dir, dest)
    except OSError:
        # Cross-device staging area: fall back to a copy.
        try:
            shutil.copytree(candidate_dir, dest)
            shutil.rmtree(candidate_dir)
        except Exception:
            if os.path.exists(backup) and not os.path.exists(dest):
                os.rename(backup, dest)
            raise
    except Exception:
        if os.path.exists(backup) and not os.path.exists(dest):
            os.rename(backup, dest)
        raise
    if os.path.exists(backup):
        shutil.rmtree(backup)


def execute(approval_path, dest=None, workdir=None):
    """
    Run an approved copy job.

    Sources are re-hashed as they are staged into a candidate directory.
    The first source whose content no longer matches its approval stops
    the job before release: the candidate directory (with the work done
    so far and a ``job-report.json``) is left in place for debugging and
    the destination is not touched, so the previously approved
    application remains usable.  When every source matches, the
    candidate is published into the approved destination.
    """
    approval = load_approval(approval_path)
    approved_dest = os.path.abspath(approval["dest"])
    if dest is None:
        dest = approved_dest
    elif os.path.abspath(dest) != approved_dest:
        raise DestinationMismatch(
            "destination %r does not match approved %r"
            % (os.path.abspath(dest), approved_dest)
        )

    candidate_dir = (
        os.path.abspath(workdir) if workdir is not None else approved_dest + ".candidate"
    )
    if os.path.exists(candidate_dir):
        shutil.rmtree(candidate_dir)
    os.makedirs(candidate_dir)

    copied = []
    changed = []
    missing = []
    for entry in approval["entries"]:
        source = entry["source"]
        if not os.path.exists(source):
            missing.append(source)
            break
        if _hash_file(source) != entry["sha256"]:
            changed.append(source)
            break
        target = os.path.join(candidate_dir, os.path.basename(entry["target"]))
        mergecopy(source, target)
        copied.append(entry)

    if changed or missing:
        report = {
            "status": "needs-reapproval",
            "dest": approved_dest,
            "changed": changed,
            "missing": missing,
            "copied": [entry["source"] for entry in copied],
        }
        with open(os.path.join(candidate_dir, REPORT_NAME), "w") as fp:
            json.dump(report, fp, indent=2, sort_keys=True)
            fp.write("\n")
        return ExecutionResult(
            False, approved_dest, candidate_dir, copied, changed, missing
        )

    _publish(candidate_dir, approved_dest)
    return ExecutionResult(True, approved_dest, candidate_dir, copied, changed, missing)
