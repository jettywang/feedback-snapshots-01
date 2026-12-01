from __future__ import annotations
import os, time, setuptools.build_meta
from setuptools.build_meta import *  # re-export prepare_metadata_for_build_wheel etc.

LOG = os.environ.get("RECORD_BACKEND_LOG", "/tmp/claude-501/audit/run/hook.log")

def _stamp(hook):
    with open(LOG, "a") as fh:
        fh.write(f"{time.strftime('%H:%M:%S')} pid={os.getpid()} hook={hook}\n")

def get_requires_for_build_wheel(config_settings=None):
    _stamp("get_requires_for_build_wheel")
    return setuptools.build_meta.get_requires_for_build_wheel(config_settings)

def get_requires_for_build_sdist(config_settings=None):
    _stamp("get_requires_for_build_sdist")
    return setuptools.build_meta.get_requires_for_build_sdist(config_settings)

def get_requires_for_build_editable(config_settings=None):
    _stamp("get_requires_for_build_editable")
    return ["setuptools"]

def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    _stamp("prepare_metadata_for_build_wheel")
    return setuptools.build_meta.prepare_metadata_for_build_wheel(
        metadata_directory, config_settings)

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _stamp("build_wheel")
    return setuptools.build_meta.build_wheel(
        wheel_directory, config_settings, metadata_directory)

def build_sdist(sdist_directory, config_settings=None):
    _stamp("build_sdist")
    return setuptools.build_meta.build_sdist(sdist_directory, config_settings)
