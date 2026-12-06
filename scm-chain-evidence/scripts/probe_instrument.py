import sys
from importlib.metadata import entry_points, version, distributions
import setuptools_scm
import vcs_versioning
import setuptools
print("python:", sys.executable, sys.version.split()[0])
print("setuptools:", setuptools.__version__, setuptools.__file__)
print("setuptools_scm dist:", version("setuptools_scm"))
print("setuptools_scm module:", setuptools_scm.__file__)
print("vcs_versioning dist:", version("vcs_versioning"))
print("vcs_versioning module:", vcs_versioning.__file__)
for group in ("setuptools.file_finders", "setuptools.finalize_distribution_options",
              "distutils.setup_keywords", "setuptools_scm.files_command",
              "setuptools_scm.files_command_fallback", "vcs_versioning.discover_workdir"):
    print(f"\n[entry_points] {group}")
    for ep in entry_points(group=group):
        print(f"  - {ep.name} -> {ep.value}")
