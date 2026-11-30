#!/usr/bin/env python3
"""Run two protected builds of the same project, each attested two ways.

Build A ("direct") : recorder runs the build program directly at project root.
Build B ("wrapper"): recorder invokes a wrapper that chdirs into
                     project/subpkg before exec'ing the same build program.

For each build we produce:
  * a real, signed in-toto Link via in_toto.runlib.in_toto_run
    (record_environment=True so environment.workdir is populated exactly as the
     library does it), and
  * a surrogate link + external observer record from surrogate_runner.

A secret env var is injected to prove disclosure redaction end to end.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from in_toto import runlib
from in_toto.models._signer import load_crypto_signer_from_pkcs8_file

LAB = Path(__file__).resolve().parent.parent
PYTHON = sys.executable
BUILD = str(LAB / "bin" / "build_step.py")
WRAPPER = str(LAB / "bin" / "wrapper_set_workdir.sh")
PROJECT = LAB / "project"
OUT = LAB / "out"

ENV = {
    "PATH": os.environ.get("PATH", ""),
    "LAB_BUILD_ID": "build-20261130-001",
    "LAB_PUBLIC_FLAG": "enabled",
    "LAB_SECRET_TOKEN": "super-secret-value-must-never-leak",
    "LAB_PRODUCT_NAME": "build-output.txt",
}


def reset_project():
    for artifact in PROJECT.rglob("build-output.txt"):
        artifact.unlink()


def reset_out():
    OUT.mkdir(exist_ok=True)
    for artifact in OUT.iterdir():
        if artifact.is_file():
            artifact.unlink()


def make_signer():
    signer_path = OUT / "ed25519.key"
    pub_path = OUT / "ed25519.pub"
    if signer_path.exists():
        return load_crypto_signer_from_pkcs8_file(str(signer_path))
    signer = CryptoSigner.generate_ed25519()
    signer_path.write_bytes(signer.private_bytes)
    pub_path.write_text(f"keyid={signer.public_key.keyid}\n")
    os.chmod(signer_path, 0o600)
    return signer


def run_real_intoto(step, cmd):
    """Call the real library. in_toto_run inherits this process's cwd and env.

    The recorder is deliberately started from the project root, so its
    parent-side os.getcwd() equals PROJECT for both builds. Only the wrapper
    build moves the *child* into project/subpkg, isolating that single
    variable for the comparison.
    """
    old_env = os.environ.copy()
    os.environ.clear()
    os.environ.update(ENV)
    old_cwd = os.getcwd()
    os.chdir(PROJECT)
    cwd_before = os.getcwd()
    try:
        metadata = runlib.in_toto_run(
            name=step,
            material_list=["."],
            product_list=["."],
            link_cmd_args=cmd,
            record_streams=True,
            record_environment=True,
            base_path=".",
            metadata_directory=str(OUT),
            signer=make_signer(),
            use_dsse=False,
        )
    finally:
        os.chdir(old_cwd)
        os.environ.clear()
        os.environ.update(old_env)
    return metadata, cwd_before


def run_surrogate(step, cmd):
    result = subprocess.run(
        [PYTHON, str(LAB / "runner" / "surrogate_runner.py"),
         step, str(PROJECT), str(OUT), "--", *cmd],
        cwd=PROJECT, env=ENV, capture_output=True, text=True, check=True,
    )
    return result.stdout.strip().splitlines()


def main():
    OUT.mkdir(exist_ok=True)
    reset_out()
    manifest = []

    scenarios = [
        ("build-a-direct", [PYTHON, BUILD, "alpha", "beta"]),
        ("build-b-wrapper", ["/bin/bash", WRAPPER, "alpha", "beta"]),
    ]

    for step, cmd in scenarios:
        reset_project()
        real_meta, recorder_cwd = run_real_intoto(step, cmd)
        real_link_file = OUT / f"{step}.link"
        real_meta.dump(str(real_link_file))

        reset_project()
        surrogate_paths = run_surrogate(step, cmd)

        manifest.append({
            "step": step,
            "recorder_cwd": recorder_cwd,
            "command_sent": cmd,
            "real_intoto_link": str(real_link_file),
            "surrogate_link": surrogate_paths[0],
            "observer": surrogate_paths[1],
        })

    (OUT / "run-manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
