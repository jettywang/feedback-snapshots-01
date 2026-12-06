#    This file is part of python-registry.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""
Follow RegLink values that point outside the current hive.

Case material routinely contains registry values of type RegLink whose data
names a location that lives in another hive. This module separates the two
responsibilities involved in reviewing such values:

- Recording the source value. Every hop of a review stores, immutably, which
  registered material was used as the source, the key path and value name,
  and the raw bytes of the value exactly as read at review time. An old
  report can therefore re-verify the source value even after materials have
  been deregistered.

- Resolving the target. A LinkResolver only ever consults materials that the
  investigator explicitly registered in a LinkRegistry. It never falls back
  to the hive the link was found in (the current host), and never substitutes
  another material that merely shares the same path or file name.

Values that are not RegLink keep their original reading: the terminal value
of a chain is fetched through the normal Registry API and stored as-is.

A link target is a UTF-16LE string of the form "<material>\\<key path>".
Well-known prefixes ("REGISTRY\\", "MACHINE\\", "USER\\") are stripped before
matching. The first remaining component names a registered material; the rest
is a key path inside that material, where the same value name is read again.
"""
from __future__ import print_function

import hashlib
from enum import Enum

from .Registry import Registry, RegLink
from .Registry import RegistryKeyNotFoundException, RegistryValueNotFoundException


class LinkStatus(Enum):
    """
    The outcome of a single hop in a link review.
    """
    #: The value was read from the registered source named by the hop.
    RESOLVED = "resolved"
    #: The link target names no registered material, or the target key or
    #: value does not exist inside the matched material.
    TARGET_UNKNOWN = "target_unknown"
    #: The material this hop would read from is not currently registered.
    SOURCE_MISSING = "source_missing"
    #: Following the link would revisit a location already seen in this review.
    LOOP_DETECTED = "loop_detected"


class LinkResolutionError(Exception):
    """
    Raised when a review cannot be brought to a stable report, for example
    when a chain exceeds the hop limit without terminating.
    """


def _normalize_material_id(material_id):
    if not isinstance(material_id, str) or not material_id.strip():
        raise ValueError("material_id must be a non-empty string")
    return material_id.strip().lower()


def parse_link_target(raw):
    """
    Decode the raw data of a RegLink value into a target string.

    Returns None if the data cannot be decoded as UTF-16LE text.
    """
    if raw is None:
        return None
    try:
        text = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return None
    return text.rstrip("\x00").strip()


def split_link_target(target):
    """
    Split a decoded link target into (material token, key path).

    Leading and trailing separators are ignored, as are the well-known
    prefixes "REGISTRY", "MACHINE" and "USER". The first remaining component
    is the material token; the rest is the key path within that material
    (possibly empty, meaning the root key).
    """
    parts = [p for p in target.replace("/", "\\").split("\\") if p]
    if parts and parts[0].lower() == "registry":
        parts = parts[1:]
    if parts and parts[0].lower() in ("machine", "user"):
        parts = parts[1:]
    if not parts:
        return None, None
    return parts[0], "\\".join(parts[1:])


class LinkHop(object):
    """
    One immutable step of a link review.

    Records which registered material was used as the source, where the value
    was read, the value itself as recorded at review time, and the outcome.
    """
    def __init__(self, source_id, key_path, value_name, status,
                 value=None, raw_value=None, target=None, detail=""):
        self.source_id = source_id
        self.key_path = key_path
        self.value_name = value_name
        self.status = status
        self.value = value
        self.raw_value = raw_value
        self.raw_sha256 = hashlib.sha256(raw_value).hexdigest() \
            if raw_value is not None else None
        self.target = target
        self.detail = detail

    def __repr__(self):
        return 'LinkHop(source_id="{0}", key_path="{1}", value_name="{2}", status="{3}")'.format(
            self.source_id, self.key_path, self.value_name, self.status.value)


class LinkReport(object):
    """
    An immutable snapshot of one review.

    The report is self-contained: every hop carries the raw source value as
    recorded at review time, so the report can be re-verified after the
    registered materials change or are removed.
    """
    def __init__(self, hops):
        self._hops = tuple(hops)

    @property
    def hops(self):
        return self._hops

    def resolved(self):
        """
        The hops that were read from a registered source.
        """
        return [h for h in self._hops if h.status is LinkStatus.RESOLVED]

    def unresolved(self):
        """
        The hops that were not actually resolved, with the reason recorded
        in each hop's status and detail.
        """
        return [h for h in self._hops if h.status is not LinkStatus.RESOLVED]

    @property
    def fully_resolved(self):
        """
        True when every hop resolved and the chain ended at a normal value.
        """
        return len(self._hops) > 0 and len(self.unresolved()) == 0

    @property
    def final_value(self):
        """
        The terminal value of a fully resolved chain, read with the normal
        Registry API. None when the chain did not fully resolve.
        """
        if not self.fully_resolved:
            return None
        return self._hops[-1].value

    def __repr__(self):
        return "LinkReport(hops={0}, fully_resolved={1})".format(
            len(self._hops), self.fully_resolved)


class LinkRegistry(object):
    """
    The set of readable materials an investigator has registered, one by one,
    for link resolution.

    Registration is the only way a hive becomes visible to a LinkResolver.
    The resolver matches link targets against the registered identifiers
    exactly (case-insensitively); it never derives a source from the current
    host hive or from another material with a same-named path.
    """
    def __init__(self):
        self._materials = {}

    def register(self, material_id, hive):
        """
        Register one readable material under an investigator-chosen id.
        `hive` may be a Registry.Registry instance, a filename, or a
        file-like object. Raises ValueError if the id is already taken.
        """
        key = _normalize_material_id(material_id)
        if key in self._materials:
            raise ValueError("material already registered: %s" % (material_id,))
        if not isinstance(hive, Registry):
            hive = Registry(hive)
        self._materials[key] = (material_id, hive)

    def deregister(self, material_id):
        """
        Remove a previously registered material. Raises KeyError if the id
        is not registered.
        """
        key = _normalize_material_id(material_id)
        if key not in self._materials:
            raise KeyError("material not registered: %s" % (material_id,))
        del self._materials[key]

    def material(self, material_id):
        """
        Return the Registry.Registry registered under `material_id`,
        or None if no such material is registered.
        """
        if not isinstance(material_id, str):
            return None
        entry = self._materials.get(material_id.strip().lower())
        if entry is None:
            return None
        return entry[1]

    def registered_ids(self):
        """
        The registered material ids, as given by the investigator.
        """
        return tuple(entry[0] for entry in self._materials.values())

    def canonical_id(self, material_id):
        """
        Return the registered id exactly as the investigator gave it, or
        None if no material is registered under `material_id`.
        """
        if not isinstance(material_id, str):
            return None
        entry = self._materials.get(material_id.strip().lower())
        if entry is None:
            return None
        return entry[0]

    def __contains__(self, material_id):
        return self.material(material_id) is not None

    def __len__(self):
        return len(self._materials)


class LinkResolver(object):
    """
    Follow RegLink values across the materials of a LinkRegistry and produce
    a LinkReport.
    """
    DEFAULT_MAX_HOPS = 64

    def __init__(self, materials):
        """
        Arguments:
        - `materials`: The LinkRegistry to resolve against. The resolver
          consults the registry live on every hop, so deregistering a
          material between reviews changes the next report.
        """
        self._materials = materials

    def resolve(self, source_id, key_path, value_name, max_hops=DEFAULT_MAX_HOPS):
        """
        Review the chain that starts at the value `key_path` : `value_name`
        in the material registered as `source_id`.

        Returns a LinkReport. The report never raises for missing materials
        or unresolvable targets; those outcomes are recorded per hop.
        Raises LinkResolutionError if the chain exceeds `max_hops` without
        terminating.
        """
        hops = []
        visited = set()
        current = (source_id, key_path, value_name)

        while True:
            sid, kpath, vname = current
            hive = self._materials.material(sid)

            if hive is None:
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.SOURCE_MISSING,
                    detail="source material is not registered: %s" % (sid,)))
                break

            visit_key = (sid.lower(), kpath.lower(), vname.lower())
            if visit_key in visited:
                value, raw = self._read_value(hive, kpath, vname)
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.LOOP_DETECTED,
                    value=value, raw_value=raw,
                    detail="following the link would revisit a location "
                           "already seen in this review"))
                break
            visited.add(visit_key)

            try:
                rvalue = hive.open(kpath).value(vname)
            except (RegistryKeyNotFoundException, RegistryValueNotFoundException):
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.TARGET_UNKNOWN,
                    detail="key or value does not exist in the registered "
                           "material: %s" % (sid,)))
                break

            raw = rvalue.raw_data()

            if rvalue.value_type() != RegLink:
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.RESOLVED,
                    value=rvalue.value(), raw_value=raw,
                    detail="terminal value read with the normal Registry API"))
                break

            target = parse_link_target(raw)
            if not target:
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.TARGET_UNKNOWN,
                    value=raw, raw_value=raw,
                    detail="link target could not be decoded"))
                break

            token, target_key_path = split_link_target(target)
            next_id = self._materials.canonical_id(token) if token else None
            if next_id is None:
                hops.append(LinkHop(
                    sid, kpath, vname, LinkStatus.TARGET_UNKNOWN,
                    value=raw, raw_value=raw, target=target,
                    detail="no registered material matches the link target; "
                           "the resolver never falls back to the current "
                           "host hive or to a same-named path"))
                break

            hops.append(LinkHop(
                sid, kpath, vname, LinkStatus.RESOLVED,
                value=raw, raw_value=raw, target=target,
                detail="followed link to material %s" % (next_id,)))

            if len(hops) >= max_hops:
                raise LinkResolutionError(
                    "link chain exceeded the hop limit of %d" % (max_hops,))
            current = (next_id, target_key_path, vname)

        return LinkReport(hops)

    @staticmethod
    def _read_value(hive, key_path, value_name):
        try:
            rvalue = hive.open(key_path).value(value_name)
        except (RegistryKeyNotFoundException, RegistryValueNotFoundException):
            return None, None
        return rvalue.value(), rvalue.raw_data()
