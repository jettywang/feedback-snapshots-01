# -*- coding: utf-8 -*-
"""
Reproducible contract tests for the unified asset ledger (Maven + PyPI).

The ledger alternately receives the same coordinate material through two real
import paths that must converge on the same business primary key:

1. PURL text ingestion through :meth:`PackageURL.from_string`, which percent
   decodes the wire form and applies the ecosystem normalization rules.
2. Upstream validated field-dictionary ingestion through
   ``PackageURL(**fields)``, where the dictionary carries *already decoded*
   field values.

A third operation serializes an imported coordinate back to a canonical PURL
and re-ingests that text. This pins the idempotency requirement: decoded
fields must not be treated as a new encoding layer on the second write.

Expected groupings are computed by the small hand-written
:func:`independent_identity` oracle from the raw legal fields; the oracle does
not call ``packageurl``, so the expected partition is independent of the
implementation under contract.

The mutation-sensitivity tests at the bottom install a test double that swaps
exactly one percent-decoding stage (the ``packageurl.unquote`` global used by
the text path). Even though every canonical string still parses, the contract
report must identify which two distinct assets were merged or which same asset
was split.

Run with::

    .venv/bin/python -m pytest tests/test_asset_ledger_contract.py -v
"""

from __future__ import annotations

from collections import Counter
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import pytest

import packageurl
from packageurl import PackageURL
from packageurl import ValidationSeverity


# Capture the real decode stage before any mutation test double is installed.
_REAL_UNQUOTE = packageurl.unquote

MODE_TEXT = "text"
MODE_FIELDS = "fields"
MODE_REINGEST = "reingest"

# Reproducibility anchors for the fixed corpus / interleaved schedule.
FIXTURE_COUNT = 12
EXPECTED_CALL_COUNT = 38
EXPECTED_TEXT_CALLS = 14
EXPECTED_FIELD_CALLS = 12
EXPECTED_REINGEST_CALLS = 12
EXPECTED_KEY_COUNT = 11

MAVEN_RESERVED_SPACE_FID = "mvn-reserved-space"
MAVEN_RESERVED_PERCENT_FID = "mvn-reserved-percent"
RESERVED_PAIR_KEY_SPACE = (
    "pkg:maven/com.example.ledger/variant-demo@1.0.0?classifier=win%20x64"
)
RESERVED_PAIR_KEY_PERCENT = (
    "pkg:maven/com.example.ledger/variant-demo@1.0.0?classifier=win%2520x64"
)


class ContractViolation(AssertionError):
    """Raised when the observed ledger partition breaks the contract."""


@dataclass(frozen=True)
class Fixture:
    """One small, legal coordinate material with an independently expected group."""

    fid: str
    group: str
    label: str
    fields: dict[str, Any]
    canonical: str
    wire_texts: tuple[str, ...]


# The corpus is deliberately small and hand-auditable. ``fields`` are the
# decoded upstream field dictionaries; ``canonical`` is the hand-computed
# business primary key (the canonical encoded PURL) every ingestion call for
# the material must record. ``wire_texts`` are the raw PURL texts that may
# arrive on the online text path, including ordering/encoding variants.
FIXTURES: tuple[Fixture, ...] = (
    Fixture(
        fid="mvn-core-jar",
        group="g-maven-core",
        label="Maven org.example.ledger/asset-core@1.4.2 (plain jar)",
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "asset-core",
            "version": "1.4.2",
        },
        canonical="pkg:maven/org.example.ledger/asset-core@1.4.2",
        wire_texts=("pkg:maven/org.example.ledger/asset-core@1.4.2",),
    ),
    Fixture(
        fid="mvn-core-pom",
        group="g-maven-core-pom",
        label="Maven asset-core packaging/type=pom (different artifact scope)",
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "asset-core",
            "version": "1.4.2",
            "qualifiers": {"type": "pom"},
        },
        canonical="pkg:maven/org.example.ledger/asset-core@1.4.2?type=pom",
        wire_texts=(
            "pkg:maven/org.example.ledger/asset-core@1.4.2?type=pom",
        ),
    ),
    Fixture(
        fid="mvn-core-classifier-tests",
        group="g-maven-core-classifier-tests",
        label="Maven asset-core classifier=tests (different artifact scope)",
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "asset-core",
            "version": "1.4.2",
            "qualifiers": {"classifier": "tests"},
        },
        canonical=(
            "pkg:maven/org.example.ledger/asset-core@1.4.2?classifier=tests"
        ),
        wire_texts=(
            "pkg:maven/org.example.ledger/asset-core@1.4.2?classifier=tests",
        ),
    ),
    Fixture(
        fid="mvn-scope-compile",
        group="g-maven-scope-compile",
        label="Maven asset-core dependency scope=compile (ledger qualifier)",
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "asset-core",
            "version": "1.4.2",
            "qualifiers": {"scope": "compile"},
        },
        canonical="pkg:maven/org.example.ledger/asset-core@1.4.2?scope=compile",
        wire_texts=(
            "pkg:maven/org.example.ledger/asset-core@1.4.2?scope=compile",
        ),
    ),
    Fixture(
        fid="mvn-scope-test",
        group="g-maven-scope-test",
        label="Maven asset-core dependency scope=test (ledger qualifier)",
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "asset-core",
            "version": "1.4.2",
            "qualifiers": {"scope": "test"},
        },
        canonical="pkg:maven/org.example.ledger/asset-core@1.4.2?scope=test",
        wire_texts=(
            "pkg:maven/org.example.ledger/asset-core@1.4.2?scope=test",
        ),
    ),
    Fixture(
        fid="mvn-case-sensitive",
        group="g-maven-case-sensitive",
        label="Maven mixed-case groupId Org.Example.Ledger / artifactId AssetCore",
        fields={
            "type": "maven",
            "namespace": "Org.Example.Ledger",
            "name": "AssetCore",
            "version": "1.4.2",
        },
        canonical="pkg:maven/Org.Example.Ledger/AssetCore@1.4.2",
        wire_texts=("pkg:maven/Org.Example.Ledger/AssetCore@1.4.2",),
    ),
    Fixture(
        fid="mvn-qualifier-order",
        group="g-qualifier-order",
        label=(
            "Maven order-demo with the same legal qualifiers "
            "(classifier/type/repository_url) in different wire orders"
        ),
        fields={
            "type": "maven",
            "namespace": "org.example.ledger",
            "name": "order-demo",
            "version": "2.0.0",
            "qualifiers": {
                "type": "jar",
                "repository_url": "https://maven.example.com/release",
                "classifier": "sources",
            },
        },
        canonical=(
            "pkg:maven/org.example.ledger/order-demo@2.0.0"
            "?classifier=sources&repository_url=https://maven.example.com/release&type=jar"
        ),
        wire_texts=(
            "pkg:maven/org.example.ledger/order-demo@2.0.0"
            "?type=jar&repository_url=https://maven.example.com/release"
            "&classifier=sources",
            "pkg:maven/org.example.ledger/order-demo@2.0.0"
            "?classifier=sources&type=jar"
            "&repository_url=https://maven.example.com/release",
        ),
    ),
    Fixture(
        fid=MAVEN_RESERVED_SPACE_FID,
        group="g-reserved-value-space",
        label=(
            "Maven variant-demo classifier decoded value 'win x64' "
            "(literal space, wire percent-encoded as %20)"
        ),
        fields={
            "type": "maven",
            "namespace": "com.example.ledger",
            "name": "variant-demo",
            "version": "1.0.0",
            "qualifiers": {"classifier": "win x64"},
        },
        canonical=RESERVED_PAIR_KEY_SPACE,
        wire_texts=(RESERVED_PAIR_KEY_SPACE,),
    ),
    Fixture(
        fid=MAVEN_RESERVED_PERCENT_FID,
        group="g-reserved-value-percent",
        label=(
            "Maven variant-demo classifier decoded value 'win%20x64' "
            "(literal percent-two-zero characters, wire encoded as %2520)"
        ),
        fields={
            "type": "maven",
            "namespace": "com.example.ledger",
            "name": "variant-demo",
            "version": "1.0.0",
            "qualifiers": {"classifier": "win%20x64"},
        },
        canonical=RESERVED_PAIR_KEY_PERCENT,
        wire_texts=(RESERVED_PAIR_KEY_PERCENT,),
    ),
    Fixture(
        fid="mvn-repository-url",
        group="g-maven-repository-url",
        label="Maven repository_url qualifier retaining ':' and '/' reserved chars",
        fields={
            "type": "maven",
            "namespace": "groovy",
            "name": "groovy",
            "version": "1.0",
            "qualifiers": {"repository_url": "https://maven.google.com"},
        },
        canonical=(
            "pkg:maven/groovy/groovy@1.0"
            "?repository_url=https://maven.google.com"
        ),
        wire_texts=(
            "pkg:maven/groovy/groovy@1.0"
            "?repository_url=https://maven.google.com",
        ),
    ),
    Fixture(
        fid="pypi-alias-underscore-case",
        group="g-pypi-django-allauth",
        label="PyPI Django_Allauth / django_allauth name-rule aliases of django-allauth",
        fields={
            "type": "pypi",
            "name": "Django_Allauth",
            "version": "1.2.3",
        },
        canonical="pkg:pypi/django-allauth@1.2.3",
        wire_texts=(
            "pkg:pypi/Django_Allauth@1.2.3",
            "pkg:pypi/django_allauth@1.2.3",
        ),
    ),
    Fixture(
        fid="pypi-canonical-dash",
        group="g-pypi-django-allauth",
        label="PyPI django-allauth canonical dash form",
        fields={
            "type": "pypi",
            "name": "django-allauth",
            "version": "1.2.3",
        },
        canonical="pkg:pypi/django-allauth@1.2.3",
        wire_texts=("pkg:pypi/django-allauth@1.2.3",),
    ),
)

FIXTURES_BY_ID: dict[str, Fixture] = {fixture.fid: fixture for fixture in FIXTURES}


def independent_identity(fields: dict[str, Any]) -> tuple[Any, ...]:
    """
    Compute the independent business identity of one decoded field dictionary.

    This is the test oracle: it hand-codes only the ecosystem identity rules
    the ledger agreed with upstream and never imports or calls packageurl.
    Qualifier values are treated as decoded literals, so the oracle never
    performs a percent-decode itself (a second decode would be the fault under
    test in the mutation cases).
    """
    ptype = fields["type"]
    namespace = fields.get("namespace")
    name = fields["name"]
    version = fields.get("version")

    if ptype == "pypi":
        # PyPI purls have no namespace; names are case-insensitive and '_' is
        # equivalent to '-' per the purl pypi normalization rule.
        if namespace:
            raise AssertionError(
                f"PyPI coordinates must not carry a namespace: {fields!r}"
            )
        namespace_norm: str | None = None
        name_norm = name.strip().lower().replace("_", "-")
    elif ptype == "maven":
        # Maven groupId (namespace) and artifactId (name) are case-sensitive.
        namespace_norm = namespace.strip("/") if namespace else None
        name_norm = name.strip("/")
    else:  # pragma: no cover - the contract corpus only covers maven and pypi
        raise AssertionError(f"unsupported ecosystem in contract corpus: {ptype!r}")

    raw_qualifiers = fields.get("qualifiers") or {}
    qualifier_pairs = tuple(
        sorted(
            (str(key).strip().lower(), str(value))
            for key, value in raw_qualifiers.items()
            if str(key).strip() and str(value).strip()
        )
    )
    return (ptype, namespace_norm, name_norm, version or None, qualifier_pairs)


@dataclass
class IngestCall:
    """One recorded ledger write and the primary key it produced."""

    seq: int
    fid: str
    mode: str
    input_ref: str
    key: str
    purl: PackageURL


class ContractLedger:
    """
    In-memory asset index used by the contract scenario.

    Every write goes through a real packageurl entry point; the ledger only
    records the resulting canonical primary key and the call provenance.
    """

    def __init__(self) -> None:
        self.calls: list[IngestCall] = []
        self._seq = 0

    def _record(
        self,
        fid: str,
        mode: str,
        purl: PackageURL,
        input_ref: str,
    ) -> IngestCall:
        self._seq += 1
        call = IngestCall(
            seq=self._seq,
            fid=fid,
            mode=mode,
            input_ref=input_ref,
            key=purl.to_string(),
            purl=purl,
        )
        self.calls.append(call)
        return call

    def ingest_text(self, fid: str, purl_text: str) -> IngestCall:
        return self._record(fid, MODE_TEXT, PackageURL.from_string(purl_text), purl_text)

    def ingest_fields(self, fid: str, fields: dict[str, Any]) -> IngestCall:
        return self._record(
            fid, MODE_FIELDS, PackageURL(**fields), "<upstream-validated-field-dict>"
        )

    def ingest_serialized_reentry(
        self, fid: str, fields: dict[str, Any]
    ) -> IngestCall:
        # Serialize the decoded field coordinate once, then run that canonical
        # string through the real text import path ("serialize then re-ingest").
        canonical_purl = PackageURL(**fields).to_string()
        reparsed = PackageURL.from_string(canonical_purl)
        return self._record(fid, MODE_REINGEST, reparsed, canonical_purl)


def build_schedule(
    fixtures: tuple[Fixture, ...] = FIXTURES,
) -> list[tuple[str, str, Any]]:
    """
    Build the deterministic interleaved ingestion plan.

    Wave 1 alternates a PURL text import and a field-dictionary import for
    each material; wave 2 serializes every field coordinate and re-ingests
    the canonical string; wave 3 feeds the remaining alternate wire encodings
    and qualifier orderings.
    """
    events: list[tuple[str, str, Any]] = []
    for fixture in fixtures:
        events.append((fixture.fid, MODE_TEXT, fixture.wire_texts[0]))
        events.append((fixture.fid, MODE_FIELDS, fixture.fields))
    for fixture in fixtures:
        events.append((fixture.fid, MODE_REINGEST, fixture.fields))
    for fixture in fixtures:
        for alternate_wire in fixture.wire_texts[1:]:
            events.append((fixture.fid, MODE_TEXT, alternate_wire))
    return events


def run_interleaved_ingestion(
    fixtures: tuple[Fixture, ...] = FIXTURES,
) -> ContractLedger:
    ledger = ContractLedger()
    for fid, mode, payload in build_schedule(fixtures):
        if mode == MODE_TEXT:
            ledger.ingest_text(fid, payload)
        elif mode == MODE_FIELDS:
            ledger.ingest_fields(fid, payload)
        elif mode == MODE_REINGEST:
            ledger.ingest_serialized_reentry(fid, payload)
        else:  # pragma: no cover - defensive
            raise AssertionError(f"unknown ingestion mode: {mode!r}")
    return ledger


@dataclass
class CallMismatch:
    seq: int
    fid: str
    mode: str
    expected_key: str
    observed_key: str


@dataclass
class MergeFinding:
    """Two or more independently expected groups landed on one primary key."""

    key: str
    fids: list[str]
    groups: list[str]


@dataclass
class SplitFinding:
    """One material's calls produced more than one primary key."""

    fid: str
    group: str
    keys: list[str]


class ContractReport:
    """Evaluate a recorded ledger run against the independent expectations."""

    def __init__(self, ledger: ContractLedger, fixtures: tuple[Fixture, ...] = FIXTURES):
        self.ledger = ledger
        self.fixtures = {fixture.fid: fixture for fixture in fixtures}
        self.mismatches: list[CallMismatch] = []
        self.merges: list[MergeFinding] = []
        self.splits: list[SplitFinding] = []
        self.expected_keys: set[str] = {fixture.canonical for fixture in fixtures}
        self.observed_keys: set[str] = set()
        self._evaluate()

    def _evaluate(self) -> None:
        for call in self.ledger.calls:
            expected_key = self.fixtures[call.fid].canonical
            if call.key != expected_key:
                self.mismatches.append(
                    CallMismatch(
                        seq=call.seq,
                        fid=call.fid,
                        mode=call.mode,
                        expected_key=expected_key,
                        observed_key=call.key,
                    )
                )

        key_to_fids: dict[str, set[str]] = defaultdict(set)
        fid_to_keys: dict[str, set[str]] = defaultdict(set)
        for call in self.ledger.calls:
            key_to_fids[call.key].add(call.fid)
            fid_to_keys[call.fid].add(call.key)

        self.observed_keys = set(key_to_fids)

        for key, fids in sorted(key_to_fids.items()):
            groups = sorted({self.fixtures[fid].group for fid in fids})
            if len(groups) > 1:
                self.merges.append(MergeFinding(key=key, fids=sorted(fids), groups=groups))

        for fid, keys in sorted(fid_to_keys.items()):
            if len(keys) > 1:
                self.splits.append(
                    SplitFinding(
                        fid=fid,
                        group=self.fixtures[fid].group,
                        keys=sorted(keys),
                    )
                )

    @property
    def ok(self) -> bool:
        return (
            not self.mismatches
            and not self.merges
            and not self.splits
            and self.observed_keys == self.expected_keys
        )

    def merge_between(self, fid_a: str, fid_b: str) -> MergeFinding | None:
        for merge in self.merges:
            if fid_a in merge.fids and fid_b in merge.fids:
                return merge
        return None

    def split_for(self, fid: str) -> SplitFinding | None:
        return next((split for split in self.splits if split.fid == fid), None)

    def render(self) -> str:
        lines = [
            "Ledger contract FAILED: "
            f"{len(self.mismatches)} mismatched calls, "
            f"{len(self.merges)} cross-group merges, "
            f"{len(self.splits)} split assets"
        ]
        for mismatch in self.mismatches:
            fixture = self.fixtures[mismatch.fid]
            lines.append(
                f"  call #{mismatch.seq} [{mismatch.mode}] "
                f"{mismatch.fid} ({fixture.label}): "
                f"expected key {mismatch.expected_key!r}, "
                f"observed key {mismatch.observed_key!r}"
            )
        for merge in self.merges:
            who = ", ".join(
                f"{fid} [{self.fixtures[fid].label}]" for fid in merge.fids
            )
            lines.append(
                f"  MERGE of distinct assets under key {merge.key!r}: {who} "
                f"(independently expected groups {merge.groups})"
            )
        for split in self.splits:
            fixture = self.fixtures[split.fid]
            lines.append(
                f"  SPLIT of the same asset {split.fid} [{fixture.label}] "
                f"(expected group {split.group}) across keys: {split.keys!r}"
            )
        missing = sorted(self.expected_keys - self.observed_keys)
        extra = sorted(self.observed_keys - self.expected_keys)
        if missing:
            lines.append(f"  missing expected primary keys: {missing!r}")
        if extra:
            lines.append(f"  unexpected primary keys: {extra!r}")
        return "\n".join(lines)

    def assert_ok(self) -> None:
        if not self.ok:
            raise ContractViolation(self.render())


def double_decode_stage(value: str) -> str:
    """
    Test double for the single percent-decoding stage: decode twice.

    The wire string still parses, but a value carrying a literal percent
    sequence (``%2520`` -> ``%20`` -> space) collapses onto the value that
    was originally an encoded reserved character (``%20`` -> space), merging
    two distinct assets.
    """
    return _REAL_UNQUOTE(_REAL_UNQUOTE(value))


def passthrough_decode_stage(value: str) -> str:
    """
    Test double for the single percent-decoding stage: skip decoding entirely.

    Text imports then keep their percent-encoding while field imports carry
    decoded literals, splitting one logical asset across two primary keys.
    """
    return value


def _run_report_with_decode_swap(
    monkeypatch: pytest.MonkeyPatch, decoder_stub: Any
) -> tuple[ContractLedger, ContractReport]:
    # Swap exactly one stage: the decode global consumed by the real text path.
    # The encoder (packageurl.quote) and every other normalization stage stay
    # untouched; monkeypatch restores the real stage after the test.
    monkeypatch.setattr(packageurl, "unquote", decoder_stub)
    ledger = run_interleaved_ingestion()
    return ledger, ContractReport(ledger)


# ---------------------------------------------------------------------------
# Independent expectation oracle
# ---------------------------------------------------------------------------


def test_corpus_size_and_oracle_partition_match_declared_groups() -> None:
    assert len(FIXTURES) == FIXTURE_COUNT

    oracle_key_by_fid = {
        fixture.fid: independent_identity(fixture.fields) for fixture in FIXTURES
    }
    for left in FIXTURES:
        for right in FIXTURES:
            oracle_same_group = (
                oracle_key_by_fid[left.fid] == oracle_key_by_fid[right.fid]
            )
            declared_same_group = left.group == right.group
            golden_key_same = left.canonical == right.canonical
            assert oracle_same_group == declared_same_group, (
                f"oracle/declared group mismatch between {left.fid} and {right.fid}"
            )
            assert golden_key_same == declared_same_group, (
                f"golden key/group mismatch between {left.fid} and {right.fid}"
            )

    # The only cross-material equivalence in the corpus is the PyPI name rule.
    equivalent_pairs = [
        (left.fid, right.fid)
        for left in FIXTURES
        for right in FIXTURES
        if left.fid < right.fid and left.group == right.group
    ]
    assert equivalent_pairs == [
        ("pypi-alias-underscore-case", "pypi-canonical-dash")
    ]


def test_independent_oracle_encodes_each_ecosystem_identity_rules() -> None:
    pypi_alias = independent_identity(FIXTURES_BY_ID["pypi-alias-underscore-case"].fields)
    pypi_canonical = independent_identity(FIXTURES_BY_ID["pypi-canonical-dash"].fields)
    assert pypi_alias == pypi_canonical
    assert pypi_alias[0] == "pypi" and pypi_alias[1] is None
    assert pypi_alias[2] == "django-allauth"

    maven_compile = independent_identity(FIXTURES_BY_ID["mvn-scope-compile"].fields)
    maven_test = independent_identity(FIXTURES_BY_ID["mvn-scope-test"].fields)
    assert maven_compile != maven_test
    assert maven_compile[1] == "org.example.ledger"
    assert maven_compile[4] == (("scope", "compile"),)
    assert maven_test[4] == (("scope", "test"),)

    mixed_case = independent_identity(FIXTURES_BY_ID["mvn-case-sensitive"].fields)
    assert mixed_case[1] == "Org.Example.Ledger"
    assert mixed_case[2] == "AssetCore"

    reserved_space = independent_identity(
        FIXTURES_BY_ID[MAVEN_RESERVED_SPACE_FID].fields
    )
    reserved_percent = independent_identity(
        FIXTURES_BY_ID[MAVEN_RESERVED_PERCENT_FID].fields
    )
    assert reserved_space[4] == (("classifier", "win x64"),)
    assert reserved_percent[4] == (("classifier", "win%20x64"),)
    assert reserved_space != reserved_percent


# ---------------------------------------------------------------------------
# Main contract: interleaved real import paths vs independent expectations
# ---------------------------------------------------------------------------


def test_interleaved_ingestion_records_exact_expected_keys_and_groups() -> None:
    ledger = run_interleaved_ingestion()
    report = ContractReport(ledger)

    assert len(ledger.calls) == EXPECTED_CALL_COUNT
    mode_counts = Counter(call.mode for call in ledger.calls)
    assert mode_counts == {
        MODE_TEXT: EXPECTED_TEXT_CALLS,
        MODE_FIELDS: EXPECTED_FIELD_CALLS,
        MODE_REINGEST: EXPECTED_REINGEST_CALLS,
    }

    # The gate raises a full merge/split diagnostic if any call drifts.
    report.assert_ok()

    assert report.observed_keys == {fixture.canonical for fixture in FIXTURES}
    assert len(report.observed_keys) == EXPECTED_KEY_COUNT
    assert report.merges == []
    assert report.splits == []
    assert report.mismatches == []

    # Every single ingestion call belongs to the independently expected group.
    for call in ledger.calls:
        expected_key = FIXTURES_BY_ID[call.fid].canonical
        assert call.key == expected_key, (
            f"call #{call.seq} {call.mode} for {call.fid} "
            f"landed on {call.key!r}, expected {expected_key!r}"
        )


@pytest.mark.parametrize("fixture", FIXTURES, ids=[fixture.fid for fixture in FIXTURES])
def test_text_and_field_import_paths_share_business_key(fixture: Fixture) -> None:
    field_purl = PackageURL(**fixture.fields)
    assert str(field_purl) == fixture.canonical

    for wire_text in fixture.wire_texts:
        text_purl = PackageURL.from_string(wire_text)
        assert text_purl == field_purl
        assert hash(text_purl) == hash(field_purl)
        assert text_purl.to_string() == fixture.canonical


@pytest.mark.parametrize("fixture", FIXTURES, ids=[fixture.fid for fixture in FIXTURES])
def test_decoded_field_dictionary_rewrite_adds_no_encoding_layer(
    fixture: Fixture,
) -> None:
    # Simulate the ledger taking the decoded fields out of a text import and
    # writing them back through the upstream field-dictionary path.
    parsed_from_text = PackageURL.from_string(fixture.wire_texts[0])
    decoded_fields = parsed_from_text.to_dict(encode=False)
    rewritten = PackageURL(**decoded_fields)

    assert rewritten == parsed_from_text
    assert rewritten.to_string() == parsed_from_text.to_string() == fixture.canonical


def test_already_decoded_reserved_values_are_encoded_exactly_once() -> None:
    space_asset = PackageURL.from_string(RESERVED_PAIR_KEY_SPACE)
    percent_asset = PackageURL.from_string(RESERVED_PAIR_KEY_PERCENT)

    assert space_asset.qualifiers["classifier"] == "win x64"
    assert percent_asset.qualifiers["classifier"] == "win%20x64"

    space_rewritten = PackageURL(**space_asset.to_dict(encode=False))
    percent_rewritten = PackageURL(**percent_asset.to_dict(encode=False))

    assert space_rewritten.to_string().endswith("classifier=win%20x64")
    assert percent_rewritten.to_string().endswith(
        "classifier=win%2520x64"
    )
    # A second encoding layer would turn '%' into '%25' again (%252520).
    assert "%2525" not in percent_rewritten.to_string()
    assert space_asset != percent_asset


def test_semantically_equivalent_qualifier_order_groups_together() -> None:
    expected_canonical = (
        "pkg:maven/org.example.ledger/order-demo@2.0.0"
        "?classifier=sources&repository_url=https://maven.example.com/release&type=jar"
    )
    shuffled_one = PackageURL.from_string(
        "pkg:maven/org.example.ledger/order-demo@2.0.0"
        "?type=jar&repository_url=https://maven.example.com/release&classifier=sources"
    )
    shuffled_two = PackageURL.from_string(
        "pkg:maven/org.example.ledger/order-demo@2.0.0"
        "?classifier=sources&type=jar"
        "&repository_url=https://maven.example.com/release"
    )
    from_fields = PackageURL(
        type="maven",
        namespace="org.example.ledger",
        name="order-demo",
        version="2.0.0",
        qualifiers={
            "type": "jar",
            "repository_url": "https://maven.example.com/release",
            "classifier": "sources",
        },
    )

    assert shuffled_one == shuffled_two == from_fields
    assert list(shuffled_one.qualifiers) == [
        "classifier",
        "repository_url",
        "type",
    ]
    assert str(shuffled_one) == expected_canonical
    assert str(shuffled_two) == expected_canonical
    assert str(from_fields) == expected_canonical


def test_display_close_reserved_character_values_remain_distinct_assets() -> None:
    space_asset = PackageURL.from_string(RESERVED_PAIR_KEY_SPACE)
    percent_asset = PackageURL.from_string(RESERVED_PAIR_KEY_PERCENT)

    assert space_asset.qualifiers["classifier"] == "win x64"
    assert percent_asset.qualifiers["classifier"] == "win%20x64"
    assert space_asset != percent_asset
    assert {space_asset.to_string(), percent_asset.to_string()} == {
        RESERVED_PAIR_KEY_SPACE,
        RESERVED_PAIR_KEY_PERCENT,
    }


def test_maven_scope_and_variant_qualifiers_keep_distinct_identity() -> None:
    base = PackageURL(
        type="maven",
        namespace="org.example.ledger",
        name="asset-core",
        version="1.4.2",
    )
    variants = (
        PackageURL(
            type="maven",
            namespace="org.example.ledger",
            name="asset-core",
            version="1.4.2",
            qualifiers={"type": "pom"},
        ),
        PackageURL(
            type="maven",
            namespace="org.example.ledger",
            name="asset-core",
            version="1.4.2",
            qualifiers={"classifier": "tests"},
        ),
        PackageURL(
            type="maven",
            namespace="org.example.ledger",
            name="asset-core",
            version="1.4.2",
            qualifiers={"scope": "compile"},
        ),
        PackageURL(
            type="maven",
            namespace="org.example.ledger",
            name="asset-core",
            version="1.4.2",
            qualifiers={"scope": "test"},
        ),
    )

    primary_keys = {base.to_string(), *(variant.to_string() for variant in variants)}
    assert len(primary_keys) == 5

    for variant in variants:
        reimported = PackageURL.from_string(variant.to_string())
        assert reimported == variant


def test_maven_namespace_and_name_are_case_sensitive() -> None:
    mixed_case = PackageURL(
        type="maven",
        namespace="Org.Example.Ledger",
        name="AssetCore",
        version="1.4.2",
    )
    lower_case = PackageURL(
        type="maven",
        namespace="org.example.ledger",
        name="asset-core",
        version="1.4.2",
    )

    assert mixed_case.namespace == "Org.Example.Ledger"
    assert mixed_case.name == "AssetCore"
    assert mixed_case != lower_case
    assert str(mixed_case) == "pkg:maven/Org.Example.Ledger/AssetCore@1.4.2"
    assert str(lower_case) == "pkg:maven/org.example.ledger/asset-core@1.4.2"


def test_pypi_name_rules_equate_case_and_underscore_dash_aliases() -> None:
    canonical = PackageURL(type="pypi", name="django-allauth", version="1.2.3")
    assert canonical.namespace is None

    for raw_name in (
        "Django_Allauth",
        "django_allauth",
        "DJANGO-ALLAUTH",
        "Django-Allauth",
    ):
        alias = PackageURL(type="pypi", name=raw_name, version="1.2.3")
        assert alias == canonical, raw_name
        assert alias.to_string() == "pkg:pypi/django-allauth@1.2.3"

    # The purl pypi rule implemented by packageurl only folds case and '_'
    # into '-'; dots and repeated separators stay distinct coordinate names.
    dotted = PackageURL(type="pypi", name="django.allauth", version="1.2.3")
    repeated = PackageURL(type="pypi", name="django--allauth", version="1.2.3")
    assert dotted.name == "django.allauth"
    assert repeated.name == "django--allauth"
    assert dotted != canonical and repeated != canonical


def test_maven_repository_url_qualifier_preserves_reserved_characters() -> None:
    purl = PackageURL.from_string(
        "pkg:maven/groovy/groovy@1.0?repository_url=https://maven.google.com"
    )
    assert purl.qualifiers["repository_url"] == "https://maven.google.com"
    assert str(purl) == (
        "pkg:maven/groovy/groovy@1.0?repository_url=https://maven.google.com"
    )


def test_corpus_coordinates_are_legal_for_their_ecosystem() -> None:
    # Every material must be a legal coordinate for its ecosystem: strict
    # validation must never emit an ERROR. The ledger's own Maven "scope"
    # qualifier is not in the Maven type registry and only yields an INFO
    # note; it is still a syntactically valid, preserved qualifier.
    for fixture in FIXTURES:
        purl = PackageURL(**fixture.fields)
        messages = purl.validate(strict=True)
        errors = [
            message.message
            for message in messages
            if message.severity == ValidationSeverity.ERROR
        ]
        assert errors == [], (fixture.fid, errors)


# ---------------------------------------------------------------------------
# Mutation-sensitivity controls: one swapped decode stage must be detected
# ---------------------------------------------------------------------------


def test_double_decode_test_double_is_caught_and_names_merged_assets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger, report = _run_report_with_decode_swap(monkeypatch, double_decode_stage)

    assert not report.ok

    # The two display-close reserved-character assets are merged onto the
    # space-valued key by the extra decode pass.
    merge = report.merge_between(
        MAVEN_RESERVED_SPACE_FID, MAVEN_RESERVED_PERCENT_FID
    )
    assert merge is not None
    assert merge.key == RESERVED_PAIR_KEY_SPACE
    assert set(merge.fids) == {
        MAVEN_RESERVED_SPACE_FID,
        MAVEN_RESERVED_PERCENT_FID,
    }
    assert report.split_for(MAVEN_RESERVED_PERCENT_FID) is not None

    rendered = report.render()
    assert MAVEN_RESERVED_SPACE_FID in rendered
    assert MAVEN_RESERVED_PERCENT_FID in rendered
    assert "win x64" in rendered
    assert "win%20x64" in rendered
    assert "MERGE of distinct assets" in rendered

    # The contract gate itself fails and its message names the merged assets.
    with pytest.raises(ContractViolation, match="MERGE of distinct assets"):
        report.assert_ok()

    # The swapped stage never makes a canonical string un-parseable: every
    # recorded key still round-trips through the text path under the double.
    for call in ledger.calls:
        PackageURL.from_string(call.key)

    # Restoring the real decode stage confirms the emitted strings were valid
    # all along; the fault was semantic grouping, not parsing.
    monkeypatch.undo()
    for call in ledger.calls:
        PackageURL.from_string(call.key)


def test_passthrough_decode_test_double_is_caught_and_names_split_assets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger, report = _run_report_with_decode_swap(monkeypatch, passthrough_decode_stage)

    assert not report.ok

    # Skipping decoding splits each reserved asset between its decoded
    # field-import key and its still-encoded text-import key, and the two
    # cross-comparison assets also collide on an intermediate key.
    assert report.split_for(MAVEN_RESERVED_SPACE_FID) is not None
    assert report.split_for(MAVEN_RESERVED_PERCENT_FID) is not None
    assert (
        report.merge_between(MAVEN_RESERVED_SPACE_FID, MAVEN_RESERVED_PERCENT_FID)
        is not None
    )

    rendered = report.render()
    assert MAVEN_RESERVED_SPACE_FID in rendered
    assert MAVEN_RESERVED_PERCENT_FID in rendered
    assert "SPLIT of the same asset" in rendered
    assert "MERGE of distinct assets" in rendered

    with pytest.raises(ContractViolation, match="Ledger contract FAILED"):
        report.assert_ok()

    # Again, every canonical string remains parseable with the swapped stage.
    for call in ledger.calls:
        PackageURL.from_string(call.key)
