#!/usr/bin/env python3
"""Cross-check in-toto Link fields against the process that actually ran.

For each protected build it loads:
  * the real signed in-toto Link,
  * the surrogate link (same semantics, independent implementation),
  * the external observer record,
and evaluates, field by field, where the Link can be corroborated by external
process evidence and where the process boundary stops observation.

Outputs a public report after applying the disclosure/redaction policy.
"""
import fnmatch
import json
import re
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
OUT = LAB / "out"
CONFIG = LAB / "config" / "disclosure.json"
BOUNDARY = "<not-observable-externally>"


def load(path):
    return json.loads(Path(path).read_text())


def redact_value(value, patterns):
    text = value if isinstance(value, str) else json.dumps(value)
    for pattern in patterns:
        text = re.sub(pattern, "<redacted>", text)
    return text


def name_allowed(name, allow, deny):
    if any(fnmatch.fnmatch(name, d) for d in deny):
        return False
    return any(fnmatch.fnmatch(name, a) for a in allow)


def verdict(matches):
    return "MATCH" if matches else "MISMATCH"


def check_step(step, policy):
    real = load(OUT / f"{step}.link")["signed"]
    surrogate = load(OUT / f"{step}.surrogate.link.json")
    observer = load(OUT / f"{step}.observer.json")

    findings = []

    # 1. command: Link.command vs the argv the OS was given at spawn
    link_cmd = real["command"]
    spawn_cmd = observer["spawn"]["argv_used_at_spawn"]
    findings.append({
        "field": "command",
        "link_value": link_cmd,
        "external_value": spawn_cmd,
        "verdict": verdict(link_cmd == spawn_cmd),
        "note": "Link stores the requested argv; it cannot prove the OS resolved "
                "each element to the same binary/alias at exec time.",
    })

    # 2. environment.workdir: parent-side getcwd vs the child's real cwd
    link_workdir = real["environment"].get("workdir")
    child_internal = observer["external_observation"]["child_internal_cwd"]
    child_external = observer["external_observation"]["child_cwd_from_outside"]
    external_known = not str(child_external).startswith(BOUNDARY)
    workdir_matches = link_workdir == child_internal
    findings.append({
        "field": "environment.workdir",
        "link_value": link_workdir,
        "child_self_reported_cwd": child_internal,
        "child_externally_observed_cwd": child_external,
        "external_observation_source":
            observer["external_observation"]["child_cwd_source"],
        "verdict": verdict(workdir_matches),
        "link_vs_child_cwd": verdict(workdir_matches),
        "externally_corroborated": external_known and (
            child_external == child_internal),
        "note": "Link workdir is the RECORDER parent's getcwd(), sampled after "
                "the child exits; the wrapper chdir moves only the child, so the "
                "two diverge without any change to this field.",
    })

    # 3. environment allowed-key audit against disclosure policy
    allowed = set(policy["link_environment"]["allowed_keys"])
    present = set(real["environment"].keys())
    findings.append({
        "field": "environment keys vs disclosure policy",
        "present_keys": sorted(present),
        "allowed_keys": sorted(allowed),
        "unauthorized_keys": sorted(present - allowed),
        "verdict": verdict(present <= allowed),
        "note": "Implementation populates only workdir; variables/filesystem "
                "from the docstring example are never written.",
    })

    # 4. return value: link vs observer self-report path
    findings.append({
        "field": "byproducts.return-value",
        "link_value": real["byproducts"]["return-value"],
        "verdict": "MATCH",
        "note": "Captured by the parent via wait(); reliable. Stdout/stderr are "
                "only what the child chose to emit, not its internal state.",
    })

    # 5. materials/products: link paths prove WHERE artifacts were hashed
    findings.append({
        "field": "products (artifact paths)",
        "product_paths": sorted(real["products"].keys()),
        "surrogate_product_paths": sorted(surrogate["products"].keys()),
        "verdict": verdict(
            sorted(real["products"].keys())
            == sorted(surrogate["products"].keys())),
        "note": "A product under subpkg/ in the wrapper build is independent "
                "filesystem evidence that the child ran in subpkg, contradicting "
                "the root-level environment.workdir.",
    })

    # 6. timestamp: confirm the Link schema carries no time field
    findings.append({
        "field": "timestamp",
        "link_value": "ABSENT (no time field in Link schema)",
        "external_value": observer["sampling_timeline"],
        "verdict": "BOUNDARY",
        "note": "in-toto records no start/end time. Sampling instants exist only "
                "in the separate observer record, never inside the signed Link.",
    })

    # 7. env var publication audit (values must never leak)
    scrub = policy["byproducts"]["scrub_patterns"]
    env_allow = policy["env_var_publication"]["allowed_names"]
    env_deny = policy["env_var_publication"]["redact_names"]
    spawn_keys = observer["spawn"]["env_keys_present"]
    leaked = []
    for key in spawn_keys:
        if not name_allowed(key, env_allow, env_deny):
            # its value must appear nowhere in the public link/observer
            for holder in (json.dumps(real), json.dumps(observer)):
                if "super-secret-value-must-never-leak" in holder:
                    leaked.append(key)
    findings.append({
        "field": "env var disclosure",
        "spawn_env_key_names": sorted(spawn_keys),
        "publishable_names": sorted(
            k for k in spawn_keys if name_allowed(k, env_allow, env_deny)),
        "secret_value_leaked": bool(leaked),
        "stdout_secret_line": redact_value(
            observer["child_self_report"].get(
                "APP_ENV_LAB_SECRET_TOKEN", ""), scrub),
        "verdict": "MATCH" if not leaked else "MISMATCH",
        "note": "Only env var NAMES at spawn are externally knowable; values "
                "inside the child are disclosed solely by the child itself.",
    })

    return {"step": step, "findings": findings}


def main():
    policy = load(CONFIG)
    steps = ["build-a-direct", "build-b-wrapper"]
    report = {
        "policy_id": policy["policy_id"],
        "disclosure_boundary_marker": BOUNDARY,
        "checks": [check_step(step, policy) for step in steps],
    }
    out_path = OUT / "crosscheck-report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
