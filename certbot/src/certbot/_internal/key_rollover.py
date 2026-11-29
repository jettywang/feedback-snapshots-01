"""Auditable key rollover plans for certificate lineages.

A key rollover plan records the requirement that the next certificate
issued for a lineage must use a freshly generated private key, even if
the lineage is configured to reuse its existing key (``--reuse-key``).

The plan is stored in its own state file, separate from the renewal
configuration file, so that reconfiguring the lineage cannot silently
reinstate the old key reuse settings. The plan stays pending until a
certificate with a new key has been successfully issued and deployed;
until then, the existing certificate keeps serving. Every issuance
attempt made while a plan is pending is appended to the plan's audit
log, together with a fingerprint of the CSR that was actually
submitted, so that the key selection can be verified after the fact.
"""
import datetime
import hashlib
import json
import logging
from typing import Any
from typing import Optional
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certbot import configuration
from certbot import crypto_util
from certbot import errors
from certbot import util
from certbot.compat import filesystem
from certbot.compat import os

if TYPE_CHECKING:
    from certbot._internal import storage

logger = logging.getLogger(__name__)

PLAN_DIR_NAME = "rollover"

#: Explanation recorded with every attempt made while a plan is pending,
#: describing why the CSR was generated from a fresh key.
SELECTION_RATIONALE = (
    "key rollover plan pending: the next certificate must use a freshly "
    "generated key, so the lineage's key reuse settings were overridden"
)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pubkey_sha256(public_key: Any) -> str:
    return _sha256_hex(public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo))


def _cert_pubkey_sha256(cert_pem: bytes) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem)
    return _pubkey_sha256(cert.public_key())


def _csr_pubkey_sha256(csr_pem: bytes) -> str:
    csr = x509.load_pem_x509_csr(csr_pem)
    return _pubkey_sha256(csr.public_key())


def plan_path(config: configuration.NamespaceConfig, lineagename: str) -> str:
    """Return the path of the key rollover plan file for a lineage.

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage

    :returns: Absolute path of the lineage's rollover plan file
    :rtype: str

    """
    return os.path.join(config.config_dir, PLAN_DIR_NAME, lineagename + ".json")


def _load_plan(path: str) -> Optional[dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            plan: dict[str, Any] = json.load(f)
            return plan
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise errors.Error(f"Unable to read key rollover plan {path}: {e}")


def _write_plan(path: str, plan: dict[str, Any]) -> None:
    plan_dir = os.path.dirname(path)
    if not os.path.isdir(plan_dir):
        filesystem.makedirs(plan_dir, 0o700)
    temp_path = path + ".new"
    if os.path.exists(temp_path):
        os.unlink(temp_path)
    with util.safe_open(temp_path, "w", chmod=0o600) as f:
        json.dump(plan, f, indent=2, sort_keys=True)
        f.write("\n")
    filesystem.replace(temp_path, path)


def _new_plan(lineagename: str) -> dict[str, Any]:
    return {
        "lineage": lineagename,
        "status": "pending",
        "created": _now(),
        "updated": _now(),
        "policy": {
            "require_new_key": True,
            "selection_rationale": SELECTION_RATIONALE,
        },
        "attempts": [],
        "previous_live": None,
        "deployed": None,
        "history": [],
    }


def plan_pending(config: configuration.NamespaceConfig, lineagename: str) -> bool:
    """Is a key rollover plan currently pending for this lineage?

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage

    :rtype: bool

    """
    plan = _load_plan(plan_path(config, lineagename))
    return plan is not None and plan.get("status") == "pending"


def ensure_plan(config: configuration.NamespaceConfig, lineagename: str) -> None:
    """Record a pending key rollover plan for the lineage.

    If a plan is already pending, this is a no-op. If a previous plan was
    completed or cancelled, it is moved into the plan's history and a fresh
    pending plan is started.

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage

    """
    path = plan_path(config, lineagename)
    plan = _load_plan(path)
    if plan is not None and plan.get("status") == "pending":
        logger.info("A key rollover plan for %s is already pending.", lineagename)
        return
    if plan is not None:
        # Re-arm: archive the finished plan and start a fresh one.
        finished = {k: v for k, v in plan.items() if k != "history"}
        new_plan = _new_plan(lineagename)
        new_plan["history"] = plan.get("history", []) + [finished]
        plan = new_plan
    else:
        plan = _new_plan(lineagename)
    _write_plan(path, plan)
    logger.info("Recorded a key rollover plan for %s: the next certificate "
                "must use a freshly generated key.", lineagename)


def cancel_plan(config: configuration.NamespaceConfig, lineagename: str) -> None:
    """Cancel a pending key rollover plan for the lineage, if any.

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage

    """
    path = plan_path(config, lineagename)
    plan = _load_plan(path)
    if plan is None or plan.get("status") != "pending":
        return
    plan["status"] = "cancelled"
    plan["updated"] = _now()
    _write_plan(path, plan)
    logger.info("Cancelled the key rollover plan for %s.", lineagename)


def _attempt_entry(outcome: str, csr: Optional[util.CSR],
                   error: Optional[str]) -> dict[str, Any]:
    attempt: dict[str, Any] = {
        "timestamp": _now(),
        "key_source": "fresh",
        "selection_rationale": SELECTION_RATIONALE,
        "outcome": outcome,
    }
    if csr is not None and csr.data is not None:
        attempt["csr_sha256"] = _sha256_hex(csr.data)
        attempt["csr_pubkey_sha256"] = _csr_pubkey_sha256(csr.data)
    if error is not None:
        attempt["error"] = error
    return attempt


def record_attempt(config: configuration.NamespaceConfig, lineagename: str, *,
                   outcome: str, csr: Optional[util.CSR] = None,
                   error: Optional[str] = None) -> None:
    """Append an issuance attempt to the lineage's pending rollover plan.

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage
    :param str outcome: Outcome of the attempt, e.g. "failure"
    :param certbot.util.CSR csr: The CSR that was submitted, if it was observed
    :param str error: Error description for failed attempts

    """
    path = plan_path(config, lineagename)
    plan = _load_plan(path)
    if plan is None or plan.get("status") != "pending":
        return
    plan["attempts"].append(_attempt_entry(outcome, csr, error))
    plan["updated"] = _now()
    _write_plan(path, plan)


def describe_current(lineage: "storage.RenewableCert") -> dict[str, Any]:
    """Describe the certificate currently deployed for the lineage.

    :param storage.RenewableCert lineage: The certificate lineage

    :returns: Version, path and fingerprints of the deployed certificate
        and of the public key it still corresponds to
    :rtype: dict

    """
    cert_path = filesystem.realpath(lineage.cert)
    with open(cert_path, "rb") as f:
        cert_pem = f.read()
    return {
        "version": lineage.latest_common_version(),
        "cert_path": cert_path,
        "cert_sha256": _sha256_hex(cert_pem),
        "pubkey_sha256": _cert_pubkey_sha256(cert_pem),
    }


def verify_rollover_csr(csr: util.CSR, key: util.Key,
                        previous_live: dict[str, Any]) -> None:
    """Verify that the CSR actually submitted fulfills the rollover plan.

    :param certbot.util.CSR csr: The CSR submitted to the ACME server
    :param certbot.util.Key key: The freshly generated private key
    :param dict previous_live: Description of the currently deployed
        certificate, as returned by :func:`describe_current`

    :raises certbot.errors.Error: If the CSR does not correspond to the
        fresh key, or still uses the key of the deployed certificate

    """
    if not crypto_util.csr_matches_pubkey(csr.data, key.pem):
        raise errors.Error(
            "Key rollover plan violated: the generated CSR does not correspond "
            "to the freshly generated private key.")
    if _csr_pubkey_sha256(csr.data) == previous_live["pubkey_sha256"]:
        raise errors.Error(
            "Key rollover plan violated: the generated CSR still uses the "
            "public key of the currently deployed certificate.")


def complete_plan(config: configuration.NamespaceConfig, lineagename: str, *,
                  previous_live: dict[str, Any], deployed_version: int,
                  cert_pem: bytes, key_pem: bytes, csr: util.CSR) -> None:
    """Mark the lineage's rollover plan completed and record the deployment.

    :param configuration.NamespaceConfig config: Certbot configuration
    :param str lineagename: Name of the certificate lineage
    :param dict previous_live: Description of the previously deployed
        certificate, as returned by :func:`describe_current`
    :param int deployed_version: Archive version that was deployed
    :param bytes cert_pem: PEM of the newly deployed certificate
    :param bytes key_pem: PEM of the freshly generated private key
    :param certbot.util.CSR csr: The CSR the certificate was issued from

    """
    path = plan_path(config, lineagename)
    plan = _load_plan(path)
    if plan is None:
        plan = _new_plan(lineagename)
    plan["attempts"].append(_attempt_entry("success", csr, None))
    plan["previous_live"] = previous_live
    plan["deployed"] = {
        "version": deployed_version,
        "cert_sha256": _sha256_hex(cert_pem),
        "pubkey_sha256": _cert_pubkey_sha256(cert_pem),
        "key_sha256": _sha256_hex(key_pem),
        "key_generation": "fresh",
    }
    plan["status"] = "completed"
    plan["updated"] = _now()
    _write_plan(path, plan)
    logger.info("Key rollover plan for %s completed: deployed certificate "
                "version %s with a freshly generated key (previous public key "
                "%s, deployed public key %s).", lineagename, deployed_version,
                previous_live["pubkey_sha256"], plan["deployed"]["pubkey_sha256"])
