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

import pytest

from packageurl import PackageURL
from packageurl.contrib.patch_compare import RELEASE_ORIGIN_QUALIFIERS
from packageurl.contrib.patch_compare import PatchStatus
from packageurl.contrib.patch_compare import compare_purl
from packageurl.contrib.patch_compare import is_same_release

# Three normal coordinates, as published upstream in an advisory.
MAVEN_ADVISORY = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
DEB_ADVISORY = "pkg:deb/debian/curl@7.50.3-1?arch=amd64&distro=jessie"
RPM_ADVISORY = "pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25"

# One vendor revision credential: a vendor mirror that rebuilt the same
# upstream version, provenanced with repository_url in the inventory.
VENDOR_REVISION = (
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    "?repository_url=https://repo.vendor.example/maven/"
)


def test_match_when_same_release_including_equal_origin():
    result = compare_purl(
        PackageURL.from_string(MAVEN_ADVISORY),
        PackageURL.from_string(MAVEN_ADVISORY),
    )

    assert result.status is PatchStatus.MATCH
    assert result.is_match
    assert result.is_conclusive
    assert is_same_release(
        PackageURL.from_string(MAVEN_ADVISORY),
        PackageURL.from_string(MAVEN_ADVISORY),
    )

    by_field = {comparison.field: comparison for comparison in result.fields}
    assert by_field["type"].status is PatchStatus.MATCH
    assert by_field["version"].advisory == "2.14.1"
    assert by_field["version"].inventory == "2.14.1"


def test_match_ignores_qualifiers_that_do_not_identify_a_release():
    # arch differs but is not a release-origin qualifier, so the deb
    # coordinates still describe the same release.
    result = compare_purl(
        PackageURL.from_string(DEB_ADVISORY),
        PackageURL.from_string("pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie"),
    )

    assert result.status is PatchStatus.MATCH
    compared_fields = {comparison.field for comparison in result.fields}
    assert "qualifiers.arch" not in compared_fields
    assert "qualifiers.distro" in compared_fields


def test_inconclusive_when_inventory_omits_release_origin():
    # The advisory names a vendor repository, the old inventory omits
    # repository_url entirely. The missing qualifier must not be backfilled
    # with Maven Central, so the same name and version stay undecidable.
    result = compare_purl(
        PackageURL.from_string(VENDOR_REVISION),
        PackageURL.from_string(MAVEN_ADVISORY),
    )

    assert result.status is PatchStatus.INCONCLUSIVE
    assert not result.is_conclusive
    assert not result.is_match

    origin = next(
        field for field in result.fields if field.field == "qualifiers.repository_url"
    )
    assert origin.advisory == "https://repo.vendor.example/maven/"
    assert origin.inventory is None
    assert origin.status is PatchStatus.INCONCLUSIVE

    assert not is_same_release(
        PackageURL.from_string(VENDOR_REVISION),
        PackageURL.from_string(MAVEN_ADVISORY),
    )


def test_inconclusive_when_version_is_omitted_on_one_side():
    result = compare_purl(
        PackageURL.from_string(MAVEN_ADVISORY),
        PackageURL.from_string("pkg:maven/org.apache.logging.log4j/log4j-core"),
    )

    assert result.status is PatchStatus.INCONCLUSIVE
    version = next(field for field in result.fields if field.field == "version")
    assert version.advisory == "2.14.1"
    assert version.inventory is None


def test_mismatch_when_same_name_and_version_come_from_different_origins():
    # Same coordinates and version, but the advisory points at Maven Central
    # while the vendor rebuilt and hosted the release elsewhere: these are not
    # the same release.
    central = (
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        "?repository_url=https://repo.maven.apache.org/maven2/"
    )
    result = compare_purl(
        PackageURL.from_string(central),
        PackageURL.from_string(VENDOR_REVISION),
    )

    assert result.status is PatchStatus.MISMATCH
    assert result.is_conclusive
    assert not result.is_match

    origin = next(
        field for field in result.fields if field.field == "qualifiers.repository_url"
    )
    assert origin.status is PatchStatus.MISMATCH
    assert origin.advisory == "https://repo.maven.apache.org/maven2/"
    assert origin.inventory == "https://repo.vendor.example/maven/"


def test_mismatch_when_distro_or_version_differs():
    deb_result = compare_purl(
        PackageURL.from_string(DEB_ADVISORY),
        PackageURL.from_string(
            "pkg:deb/debian/curl@7.50.3-1?arch=amd64&distro=stretch"
        ),
    )
    assert deb_result.status is PatchStatus.MISMATCH
    distro = next(
        field for field in deb_result.fields if field.field == "qualifiers.distro"
    )
    assert distro.status is PatchStatus.MISMATCH

    rpm_result = compare_purl(
        PackageURL.from_string(RPM_ADVISORY),
        PackageURL.from_string(
            "pkg:rpm/fedora/curl@7.50.3-2.fc25?arch=i386&distro=fedora-25"
        ),
    )
    assert rpm_result.status is PatchStatus.MISMATCH
    version = next(field for field in rpm_result.fields if field.field == "version")
    assert version.advisory == "7.50.3-1.fc25"
    assert version.inventory == "7.50.3-2.fc25"


def test_mismatch_takes_precedence_over_inconclusive_fields():
    # Namespace is missing on one side (inconclusive) but the version is
    # asserted differently (mismatch): the overall result is a mismatch.
    result = compare_purl(
        PackageURL.from_string(MAVEN_ADVISORY),
        PackageURL.from_string(
            "pkg:maven/org.example/log4j-core@2.14.2"
        ),
    )

    assert result.status is PatchStatus.MISMATCH
    statuses = {field.status for field in result.fields}
    assert PatchStatus.MISMATCH in statuses


def test_three_outcomes_are_distinct_and_traceable():
    fixtures = [
        (MAVEN_ADVISORY, MAVEN_ADVISORY, PatchStatus.MATCH),
        (VENDOR_REVISION, MAVEN_ADVISORY, PatchStatus.INCONCLUSIVE),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
            "?repository_url=https://repo.maven.apache.org/maven2/",
            VENDOR_REVISION,
            PatchStatus.MISMATCH,
        ),
    ]

    observed = set()
    for advisory_purl, inventory_purl, expected in fixtures:
        result = compare_purl(
            PackageURL.from_string(advisory_purl),
            PackageURL.from_string(inventory_purl),
        )
        assert result.status is expected
        observed.add(result.status)
        # Every result carries per-field evidence with both raw values.
        for field in result.fields:
            assert isinstance(field.status, PatchStatus)
            assert hasattr(field, "advisory")
            assert hasattr(field, "inventory")

    assert observed == {
        PatchStatus.MATCH,
        PatchStatus.INCONCLUSIVE,
        PatchStatus.MISMATCH,
    }


def test_result_to_dict_is_serializable():
    result = compare_purl(
        PackageURL.from_string(VENDOR_REVISION),
        PackageURL.from_string(MAVEN_ADVISORY),
    )

    data = result.to_dict()
    assert data["status"] == "inconclusive"
    assert data["advisory"] == VENDOR_REVISION
    assert all(
        set(field) == {"field", "advisory", "inventory", "status"}
        for field in data["fields"]
    )


def test_origin_qualifiers_are_the_spec_defined_keys():
    assert RELEASE_ORIGIN_QUALIFIERS == frozenset(("repository_url", "distro"))


def test_compare_purl_rejects_non_purl_arguments():
    with pytest.raises(ValueError):
        compare_purl(MAVEN_ADVISORY, PackageURL.from_string(MAVEN_ADVISORY))

    with pytest.raises(ValueError):
        compare_purl(PackageURL.from_string(MAVEN_ADVISORY), MAVEN_ADVISORY)


def test_serialization_is_unchanged_by_patch_comparison():
    # The comparison is read-only: purl strings and dicts keep their existing
    # generic serialization, including qualifiers unrelated to the release.
    advisory = PackageURL.from_string(DEB_ADVISORY)
    inventory = PackageURL.from_string(
        "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie"
    )
    compare_purl(advisory, inventory)

    assert advisory.to_string() == DEB_ADVISORY
    assert inventory.to_string() == (
        "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie"
    )
    assert advisory.to_dict()["qualifiers"] == {"arch": "amd64", "distro": "jessie"}
