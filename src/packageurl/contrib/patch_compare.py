# -*- coding: utf-8 -*-
#
# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Visit https://github.com/package-url/packageurl-python for support and
# download.

"""
Offline comparison of Package URLs for vulnerability patch matching.

An advisory publishes the purl coordinates of an upstream, vulnerable release.
An inventory may instead store a vendor-rebuilt or backported package that
reuses the same name and version, but is not the same release. This module
decides, without any network access, whether two purls identify the same
release so that patch matching can tell:

- a confirmed same release (:class:`PatchStatus.MATCH`),
- a confirmed different release (:class:`PatchStatus.MISMATCH`),
- or an undecidable case where one side simply does not assert enough
  evidence (:class:`PatchStatus.INCONCLUSIVE`).

Only the fields that identify a release within its ecosystem are compared:
the ``type``, ``namespace``, ``name`` and ``version`` components, plus the
release-origin qualifiers ``repository_url`` and ``distro`` defined by the
purl specification. Other qualifiers (such as ``arch`` or ``classifier``) and
the ``subpath`` do not identify a release and are ignored.

A field that is omitted is treated as "unknown" rather than backfilled with
the ecosystem default public repository: an old inventory purl without a
``repository_url`` qualifier is never assumed to come from the default
registry. Two asserted values that differ are a mismatch; a value asserted on
only one side makes the comparison inconclusive.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Union

from packageurl import PackageURL

#: Qualifier keys that, per the purl specification, identify where a release
#: of a package comes from. ``repository_url`` names an alternative,
#: non-default repository or registry while ``distro`` names the distribution
#: for ecosystems (such as deb, rpm, apk and alpm) without a default
#: repository.
RELEASE_ORIGIN_QUALIFIERS = frozenset(("repository_url", "distro"))


class PatchStatus(str, Enum):
    """
    Outcome of an offline patch comparison between two purls.
    """

    #: Both purls assert the same release identity.
    MATCH = "match"

    #: Both purls assert release-identifying fields that conflict.
    MISMATCH = "mismatch"

    #: A release-identifying field is asserted on only one side: the data does
    #: not suffice to confirm or deny that the releases are the same.
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class FieldComparison:
    """
    Evidence recorded for one release-identifying purl field.

    ``advisory`` and ``inventory`` hold the asserted values or ``None`` when
    the corresponding purl omits the field.
    """

    field: str
    advisory: Union[str, None]
    inventory: Union[str, None]
    status: PatchStatus

    def to_dict(self) -> dict[str, Union[str, None]]:
        return {
            "field": self.field,
            "advisory": self.advisory,
            "inventory": self.inventory,
            "status": self.status.value,
        }


@dataclass(frozen=True)
class PatchComparison:
    """
    Result of comparing an advisory purl against an inventory purl.

    ``fields`` keeps the per-field evidence so that a mismatch or an
    inconclusive result can be traced back to the exact values that differ or
    that are missing.
    """

    advisory: PackageURL
    inventory: PackageURL
    status: PatchStatus
    fields: tuple[FieldComparison, ...]

    @property
    def is_match(self) -> bool:
        return self.status is PatchStatus.MATCH

    @property
    def is_conclusive(self) -> bool:
        return self.status is not PatchStatus.INCONCLUSIVE

    def to_dict(self) -> dict[str, object]:
        return {
            "advisory": self.advisory.to_string(),
            "inventory": self.inventory.to_string(),
            "status": self.status.value,
            "fields": [field.to_dict() for field in self.fields],
        }


def _compare_field(
    field: str,
    advisory_value: Union[str, None],
    inventory_value: Union[str, None],
) -> FieldComparison:
    """
    Compare one release-identifying field without default backfilling.

    An omitted value (``None``) means "unknown". Two asserted values are
    compared literally after the standard purl normalization already applied
    when the PackageURL objects were built.
    """
    if advisory_value is None or inventory_value is None:
        if advisory_value is None and inventory_value is None:
            status = PatchStatus.MATCH
        else:
            status = PatchStatus.INCONCLUSIVE
    elif advisory_value == inventory_value:
        status = PatchStatus.MATCH
    else:
        status = PatchStatus.MISMATCH

    return FieldComparison(
        field=field,
        advisory=advisory_value,
        inventory=inventory_value,
        status=status,
    )


def compare_purl(advisory: PackageURL, inventory: PackageURL) -> PatchComparison:
    """
    Compare two PackageURL objects offline for patch matching.

    ``advisory`` is the coordinate published by a vulnerability advisory and
    ``inventory`` is a coordinate stored for an installed or available
    package, including possible vendor rebuilds and backports. Return a
    :class:`PatchComparison` whose :class:`PatchStatus` separates a confirmed
    same release, a confirmed different release and an evidence shortage.

    The comparison never performs network access and never fills omitted
    fields with an ecosystem default such as the default public repository.
    """
    if not isinstance(advisory, PackageURL) or not isinstance(inventory, PackageURL):
        raise ValueError(
            "compare_purl() expects two PackageURL objects: "
            f"got {advisory!r} and {inventory!r}."
        )

    comparisons = [
        _compare_field("type", advisory.type, inventory.type),
        _compare_field("namespace", advisory.namespace, inventory.namespace),
        _compare_field("name", advisory.name, inventory.name),
        _compare_field("version", advisory.version, inventory.version),
    ]

    advisory_origins = {
        key: value
        for key, value in advisory.qualifiers.items()
        if key in RELEASE_ORIGIN_QUALIFIERS
    }
    inventory_origins = {
        key: value
        for key, value in inventory.qualifiers.items()
        if key in RELEASE_ORIGIN_QUALIFIERS
    }
    for key in sorted(advisory_origins.keys() | inventory_origins.keys()):
        comparisons.append(
            _compare_field(
                field=f"qualifiers.{key}",
                advisory_value=advisory_origins.get(key),
                inventory_value=inventory_origins.get(key),
            )
        )

    statuses = {comparison.status for comparison in comparisons}
    if PatchStatus.MISMATCH in statuses:
        overall = PatchStatus.MISMATCH
    elif PatchStatus.INCONCLUSIVE in statuses:
        overall = PatchStatus.INCONCLUSIVE
    else:
        overall = PatchStatus.MATCH

    return PatchComparison(
        advisory=advisory,
        inventory=inventory,
        status=overall,
        fields=tuple(comparisons),
    )


def is_same_release(advisory: PackageURL, inventory: PackageURL) -> bool:
    """
    Return True if both purls provably identify the same release.

    Evidence shortages and mismatches both return False; use
    :func:`compare_purl` when those two outcomes must be distinguished.
    """
    return compare_purl(advisory, inventory).is_match
