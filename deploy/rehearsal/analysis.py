"""Turn generated NETCONF requests into comparable facts.

Three facts are compared between adapter versions, matching the rehearsal
brief:

* request category  - what kind of RPC the handler actually produced
* capability needs  - capabilities asserted by the code plus capabilities the
                      request implies through datastores, URLs, options and
                      vendor XML namespaces
* operation scope   - datastores, URLs, formats, options and RPC extensions
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

from lxml import etree

from ncclient.capabilities import Capabilities

from ncclient.xml_ import (
    BASE_NS_1_0,
    NETCONF_MONITORING_NS,
    NETCONF_NOTIFICATION_NS,
    NETCONF_WITH_DEFAULTS_NS,
    YANG_NS_1_0,
)

CORE_ROOTS = {
    "get",
    "get-config",
    "get-schema",
    "edit-config",
    "copy-config",
    "delete-config",
    "validate",
    "commit",
    "discard-changes",
    "cancel-commit",
    "lock",
    "unlock",
    "close-session",
    "kill-session",
    "create-subscription",
    "poweroff-machine",
    "reboot-machine",
}

READ_ROOTS = {
    "get",
    "get-config",
    "get-schema",
    "get-configuration",
    "get-bulk",
    "get-bulk-config",
    "get-chassis-inventory",
    "get-interface-information",
    "get-software-information",
}

CONFIG_WRITE_ROOTS = {
    "edit-config",
    "copy-config",
    "delete-config",
    "load-configuration",
    "load",
    "rollback",
}

OPERATION_ROOTS = {
    "commit",
    "commit-configuration",
    "discard-changes",
    "cancel-commit",
    "validate",
    "lock",
    "unlock",
}

SESSION_ROOTS = {"close-session", "kill-session"}
SUBSCRIPTION_ROOTS = {"create-subscription"}
EXEC_ROOTS = {
    "poweroff-machine",
    "reboot-machine",
    "action",
    "cli",
    "command",
    "exec-command",
    "execute-action",
    "execute-cli",
    "md-cli-raw-command",
    "request-halt",
    "request-reboot",
    "save",
    "save-config",
}

STANDARD_PROTOCOL_NAMESPACES = {
    BASE_NS_1_0,
    NETCONF_MONITORING_NS,
    NETCONF_NOTIFICATION_NS,
    NETCONF_WITH_DEFAULTS_NS,
}

PAYLOAD_ROOTS = {
    "config",
    "configuration",
    "configuration-text",
    "configuration-set",
    "configuration-json",
    "data",
    "filter",
    "source",
    "target",
}

MSG_ID_PLACEHOLDER = "urn:uuid:00000000-0000-0000-0000-000000000000"


def local_name(tag: str) -> str:
    if tag.startswith("{"):
        return tag.split("}", 1)[1]
    return tag


def namespace_of(tag: str) -> Optional[str]:
    if tag.startswith("{"):
        return tag[1:].split("}", 1)[0]
    return None


def category_for(root_local: str) -> str:
    if root_local in READ_ROOTS:
        return "read"
    if root_local in CONFIG_WRITE_ROOTS:
        return "config-write"
    if root_local in OPERATION_ROOTS:
        return "operation"
    if root_local in SESSION_ROOTS:
        return "session"
    if root_local in SUBSCRIPTION_ROOTS:
        return "subscription"
    if root_local in EXEC_ROOTS:
        return "exec"
    return "generic"


def _normalized_element(element) -> Dict[str, Any]:
    attributes = []
    for key, value in sorted(element.attrib.items()):
        if local_name(key) == "message-id":
            continue
        attributes.append([key, value])
    text = element.text
    if text is not None:
        text = text.strip()
        if not text:
            text = None
    return {
        "tag": element.tag,
        "attrs": attributes,
        "text": text,
        "children": [_normalized_element(child) for child in element],
    }


def _collect_protocol_namespaces(operation) -> List[str]:
    found = set()

    def walk(node):
        if not isinstance(node.tag, str):
            return
        name = local_name(node.tag)
        ns = namespace_of(node.tag)
        if ns and ns not in STANDARD_PROTOCOL_NAMESPACES:
            found.add(ns)
        for key in node.attrib:
            ans = namespace_of(key)
            if ans and ans not in STANDARD_PROTOCOL_NAMESPACES:
                found.add(ans)
        if name in PAYLOAD_ROOTS:
            return
        for child in node:
            walk(child)

    walk(operation)
    return sorted(found)


def _collect_path(element) -> List[str]:
    path = []

    def walk(node):
        if not isinstance(node.tag, str):
            return
        path.append(local_name(node.tag))
        for child in node:
            walk(child)

    walk(element)
    return path


def _parse_request(xml_text: str):
    parser = etree.XMLParser(remove_blank_text=False, huge_tree=True)
    byte_text = xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text
    root = etree.fromstring(byte_text, parser=parser)
    if local_name(root.tag) != "rpc":
        raise ValueError("generated request does not start with <rpc>")
    children = [child for child in root if isinstance(child.tag, str)]
    if not children:
        raise ValueError("generated request has no operation element")
    return root, children[0]


def _scope_from_request(operation, root_local: str) -> Dict[str, Any]:
    sources: List[str] = []
    targets: List[str] = []
    urls: List[str] = []
    formats: List[str] = []
    options: Dict[str, Any] = {}

    def walk(node):
        if not isinstance(node.tag, str):
            return
        name = local_name(node.tag)
        if name in ("source", "target"):
            for child in node:
                if not isinstance(child.tag, str):
                    continue
                child_name = local_name(child.tag)
                if child_name == "url":
                    urls.append(child.text or "")
                elif name == "source":
                    sources.append(child_name)
                else:
                    targets.append(child_name)
        if name in ("with-defaults", "test-option", "error-option"):
            options[name] = (node.text or "").strip()
        if "format" in node.attrib:
            formats.append(node.attrib["format"])
        if name in PAYLOAD_ROOTS:
            return
        for child in node:
            walk(child)

    walk(operation)

    datastores = set(sources + targets)
    # RFC 6241 binds these RPCs to the candidate datastore even though the
    # request element carries no explicit <target>.  Vendor load/rollback
    # RPCs are intentionally not guessed here: their XML does not state a
    # datastore, so the report must not invent one.
    if root_local in ("commit", "commit-configuration", "discard-changes", "cancel-commit"):
        datastores.add("candidate")
    if root_local == "validate" and not datastores:
        datastores.add("candidate")

    if root_local in ("close-session", "kill-session"):
        kind = "session"
    elif root_local == "create-subscription":
        kind = "subscription"
    elif root_local in ("lock", "unlock"):
        kind = "datastore-lock"
    elif root_local == "validate":
        kind = "config-validate"
    elif root_local in CONFIG_WRITE_ROOTS or root_local in (
        "commit",
        "commit-configuration",
        "discard-changes",
        "cancel-commit",
        "rollback",
    ):
        kind = "config-write"
    elif root_local in READ_ROOTS:
        kind = "config-read" if sources else "state-read"
    elif targets or sources:
        kind = "config"
    elif root_local in EXEC_ROOTS or root_local in OPERATION_ROOTS:
        kind = "device-execution"
    else:
        kind = "generic"

    return {
        "kind": kind,
        "sources": sorted(set(sources)),
        "targets": sorted(set(targets)),
        "urls": sorted(set(urls)),
        "datastores": sorted(datastores),
        "formats": sorted(set(formats)),
        "options": options,
    }


def _namespace_advertised(namespace: str, advertised: Iterable[str]) -> bool:
    for capability in advertised:
        if capability.split("?", 1)[0] == namespace:
            return True
    return False


def _implied_capabilities(
    root_local: str,
    scope: Dict[str, Any],
    protocol_namespaces: List[str],
    advertised: List[str],
) -> List[str]:
    implied = set()
    for datastore in scope["datastores"]:
        if datastore == "candidate":
            implied.add(":candidate")
        elif datastore == "startup":
            implied.add(":startup")
        elif datastore == "running" and scope["kind"] == "config-write":
            implied.add(":writable-running")
    if scope["urls"]:
        implied.add(":url")
    if "with-defaults" in scope["options"]:
        implied.add(":with-defaults")
    if "test-option" in scope["options"]:
        implied.add(":validate")
        if scope["options"]["test-option"] == "test-only":
            implied.add(":validate:1.1")
    if scope["options"].get("error-option") == "rollback-on-error":
        implied.add(":rollback-on-error")
    if root_local == "create-subscription":
        implied.add(":notification")
    for namespace in protocol_namespaces:
        if namespace == YANG_NS_1_0 or not _namespace_advertised(namespace, advertised):
            implied.add(namespace)
        else:
            implied.add(namespace)
    return sorted(implied)


def _short(capability: str) -> str:
    if capability.startswith("urn:ietf:params:netconf:capability:"):
        parts = capability.split(":")
        return ":" + ":".join(parts[4:])
    if capability.startswith("urn:ietf:params:xml:ns:netconf:base:"):
        return ":base:" + capability.rsplit(":", 1)[1]
    return capability


def required_capability_report(
    asserted_checks: List[Dict[str, Any]],
    implied_capabilities: List[str],
    advertised: List[str],
    protocol_namespaces: List[str],
    root_local: str,
) -> Dict[str, Any]:
    capability_set = set(advertised)
    asserted = []
    for check in asserted_checks:
        name = check["capability"]
        if any(item["capability"] == name for item in asserted):
            continue
        asserted.append({"capability": name, "present": check["present"]})

    required = [item["capability"] for item in asserted]
    for capability in implied_capabilities:
        if capability not in required:
            required.append(capability)

    enforced_missing = [item["capability"] for item in asserted if not item["present"]]
    asserted_names = {item["capability"] for item in asserted}
    implied_only = [cap for cap in implied_capabilities if cap not in asserted_names]

    advertised_caps = Capabilities(advertised)

    def is_present(capability: str) -> bool:
        if capability.startswith(":") or capability.startswith("urn:ietf:params:netconf:capability"):
            try:
                return capability in advertised_caps
            except Exception:
                return False
        if capability in capability_set:
            return True
        if capability.startswith("urn:") or capability.startswith("http"):
            return _namespace_advertised(capability, advertised)
        return False

    implied_missing = [cap for cap in implied_only if not is_present(cap)]

    unadvertised_namespaces = [
        ns for ns in protocol_namespaces if not _namespace_advertised(ns, advertised)
    ]

    vendor_rpc_unasserted = root_local not in CORE_ROOTS and not asserted

    return {
        "asserted": asserted,
        "required": required,
        "enforced_missing": enforced_missing,
        "implied_only": implied_only,
        "implied_missing": implied_missing,
        "unadvertised_namespaces": unadvertised_namespaces,
        "vendor_rpc_unasserted": vendor_rpc_unasserted,
        "vendor_rpc": root_local not in CORE_ROOTS,
    }


def summarize_request(xml_text: str, advertised: List[str]) -> Dict[str, Any]:
    root, operation = _parse_request(xml_text)
    root_local = local_name(operation.tag)
    root_ns = namespace_of(operation.tag)
    scope = _scope_from_request(operation, root_local)
    protocol_namespaces = _collect_protocol_namespaces(operation)
    normalized = _normalized_element(operation)
    signature = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    clean_root = etree.fromstring(
        xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text
    )
    for node in clean_root.iter():
        if "message-id" in node.attrib:
            node.attrib["message-id"] = MSG_ID_PLACEHOLDER

    return {
        "signature_sha256": signature,
        "operation_root": {"local": root_local, "namespace": root_ns},
        "operation_path": _collect_path(operation),
        "category": category_for(root_local),
        "scope": scope,
        "namespaces": protocol_namespaces,
        "implied_capabilities": _implied_capabilities(
            root_local, scope, protocol_namespaces, advertised
        ),
        "xml": etree.tostring(clean_root, encoding="unicode"),
    }
