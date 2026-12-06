import json
import os
import traceback
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / "repo"
result = {"cwd": os.getcwd(), "repo": str(REPO)}

from setuptools_scm import get_version

for label, kwargs in [
    ("get_version_default_root_dot", {}),
    ("get_version_root_dotdot", {"root": ".."}),
]:
    try:
        result[label] = get_version(**kwargs)
    except Exception as exc:
        result[label] = {"ERROR": f"{type(exc).__name__}: {exc}"}

from vcs_versioning.overrides import GlobalOverrides

with GlobalOverrides.from_env("SETUPTOOLS_SCM"):
    try:
        from setuptools_scm._integration.pyproject_reading import (
            read_pyproject as hook_read_pyproject,
        )
        from vcs_versioning._environment import VcsEnvironment

        pyproject_data = hook_read_pyproject()
        env = VcsEnvironment.from_env("SETUPTOOLS_SCM")
        cfg = env.build_config(dist_name="probe", pyproject_data=pyproject_data)
        resolved = cfg._resolved_paths
        result["hook_config"] = {
            "root_field": str(cfg.root),
            "relative_to": str(cfg.relative_to),
            "scm_probe_root": str(resolved.scm_probe_root),
            "project_dir": str(resolved.project_dir),
            "project_path": resolved.project_path,
            "search_parent_directories": cfg.search_parent_directories,
            "tag_regex": getattr(cfg.tag.regex, "pattern", str(cfg.tag.regex)),
        }
        workdir = cfg.discover_workdir()
        result["hook_workdir"] = (
            None
            if workdir is None
            else {
                "class": type(workdir).__module__ + "." + type(workdir).__name__,
                "path": str(getattr(workdir, "path", None)),
                "project_root": str(getattr(workdir, "project_root", None)),
            }
        )
        if workdir is not None:
            scm_version = workdir.get_scm_version()
            if scm_version is not None:
                from vcs_versioning._version_schemes import format_version

                result["hook_scm_version"] = {
                    "tag": str(scm_version.tag),
                    "distance": scm_version.distance,
                    "node": scm_version.node,
                    "dirty": scm_version.dirty,
                    "branch": scm_version.branch,
                    "formatted": format_version(scm_version),
                }
            try:
                result["workdir_tracked_files"] = sorted(
                    workdir.list_tracked_files(workdir.project_root)
                )
            except Exception:
                result["workdir_tracked_files_error"] = traceback.format_exc()
    except Exception:
        result["hook_chain_error"] = traceback.format_exc()

from importlib.metadata import entry_points

eps = entry_points(group="setuptools.file_finders")
ep = next((e for e in eps if e.name == "setuptools_scm"), None)
result["finder_entry_value"] = ep.value if ep else None
if ep is not None:
    finder = ep.load()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            result["entry_finder_path_empty"] = sorted(finder(""))
        except Exception:
            result["entry_finder_path_empty_error"] = traceback.format_exc()
    result["entry_finder_warnings"] = sorted(
        {f"{type(w.message).__name__}: {w.message}" for w in caught}
    )

try:
    from setuptools.command.sdist import walk_revctrl

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result["walk_revctrl"] = sorted(walk_revctrl())
    result["walk_revctrl_warnings"] = sorted(
        {f"{type(w.message).__name__}: {w.message}" for w in caught}
    )
except Exception:
    result["walk_revctrl_error"] = traceback.format_exc()

try:
    from vcs_versioning._file_finders._git import git_find_files

    result["backend_git_find_files_cwd"] = sorted(git_find_files(os.getcwd()))
    result["backend_git_find_files_repo_root"] = sorted(git_find_files(str(REPO)))
except Exception:
    result["backend_finder_error"] = traceback.format_exc()

print(json.dumps(result, indent=2, ensure_ascii=False))
