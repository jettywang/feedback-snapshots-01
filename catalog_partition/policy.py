"""Shared partition authorization used by both catalog reading entries.

The scenario is a pair of suppliers' project catalogs read with defusedxml:

* one entry reads the whole XML tree and checks every catalog item afterwards;
* the other reads the document segment by segment (``iterparse``) and hands
  approved items to the ingestion job as soon as a segment is complete.

A *partition block* is an element carrying the unprefixed ``partition``
attribute (for example ``<block partition="alpha" xmlns:cat="urn:ns/alpha">``).
Different blocks are allowed to reuse the same display prefix while binding it
to different namespace URIs.  Authorization therefore rests on the expanded
Clark name (``{namespace}local``) together with the partition's own license,
never on the lexical prefix.

Both entries call :meth:`CatalogPolicy.authorize`, which is the single
partition check the two paths are收拢 (unified) around.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Iterable, Optional, Tuple

PARTITION_ATTR = "partition"
BLOCK_ID_ATTR = "id"
ENTRY_ID_ATTR = "id"


def split_clark(tag: str) -> Tuple[Optional[str], str]:
    """Split an ElementTree Clark tag into ``(namespace, local_name)``.

    Tags without a namespace (plain ``local`` names) yield ``(None, local)``.
    """
    if tag.startswith("{"):
        namespace, local_name = tag[1:].split("}", 1)
        return namespace, local_name
    return None, tag


@dataclass(frozen=True)
class PartitionLicense:
    """The admission contract of one catalog partition."""

    partition_id: str
    namespace: str
    admitted_locals: FrozenSet[str]


@dataclass(frozen=True)
class Decision:
    """Result of the shared partition check."""

    allowed: bool
    reason: str


class CatalogPolicy:
    """Name-based admission table keyed by partition id.

    A candidate is admitted only when its expanded namespace equals the
    partition's licensed namespace *and* its expanded local name is in that
    partition's admitted set.  The same lexical prefix+local spelling in two
    rebound blocks is therefore decided by each block's own license.
    """

    def __init__(self, licenses: Iterable[PartitionLicense]) -> None:
        self._licenses = {license.partition_id: license for license in licenses}

    def license_for(self, partition_id: str) -> Optional[PartitionLicense]:
        return self._licenses.get(partition_id)

    def authorize(self, partition_id: str, expanded_name: str) -> Decision:
        license_ = self._licenses.get(partition_id)
        if license_ is None:
            return Decision(
                False,
                "no admission license registered for partition %r" % partition_id,
            )
        namespace, local_name = split_clark(expanded_name)
        if namespace != license_.namespace:
            return Decision(
                False,
                "expanded name %r resolves to namespace %r, but partition %r "
                "is licensed for namespace %r"
                % (expanded_name, namespace, partition_id, license_.namespace),
            )
        if local_name not in license_.admitted_locals:
            return Decision(
                False,
                "local name %r is not admitted by partition %r "
                "(admitted locals: %s)"
                % (
                    local_name,
                    partition_id,
                    ", ".join(sorted(license_.admitted_locals)) or "<none>",
                ),
            )
        return Decision(
            True,
            "expanded name %r admitted under partition %r license"
            % (expanded_name, partition_id),
        )


# Namespaces of the short canonical catalog.  The alpha and beta blocks both
# use the display prefix ``cat`` but legally bind it to different URIs.
NS_ROOT = "urn:catalog:root"
NS_ALPHA = "urn:catalog:partition:alpha"
NS_COMMON = "urn:catalog:partition:common"
NS_BETA = "urn:catalog:partition:beta"

CANONICAL_LICENSES = (
    # First same-prefix block: supplier alpha admits ``entry`` elements only;
    # its ``draft`` entries stay out of the ingestion scope.
    PartitionLicense("alpha", NS_ALPHA, frozenset(("entry",))),
    # The shared catalog elsewhere has its own common partition license.
    PartitionLicense("common", NS_COMMON, frozenset(("entry", "shared"))),
    # Later block reusing prefix ``cat`` under beta's namespace: beta admits
    # ``listing`` but not the same-spelled ``entry`` elements.
    PartitionLicense("beta", NS_BETA, frozenset(("listing",))),
)

DEFAULT_POLICY = CatalogPolicy(CANONICAL_LICENSES)
