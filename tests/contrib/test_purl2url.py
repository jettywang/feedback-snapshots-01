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

from packageurl.contrib import purl2url
from packageurl.contrib import route


def test_purl2url_get_repo_url():
    purls_url = {
        "pkg:github/tg1999/fetchcode": "https://github.com/tg1999/fetchcode",
        "pkg:github/tg1999/fetchcode@master": "https://github.com/tg1999/fetchcode/tree/master",
        "pkg:github/tg1999/fetchcode@master#tests": "https://github.com/tg1999/fetchcode/tree/master",
        "pkg:github/nexb/scancode-toolkit@3.1.1?version_prefix=v": "https://github.com/nexb/scancode-toolkit/tree/v3.1.1",
        "pkg:github/tg1999": None,
        "pkg:cargo/rand@0.7.2": "https://crates.io/crates/rand/0.7.2",
        "pkg:cargo/abc": "https://crates.io/crates/abc",
        "pkg:gem/bundler@2.3.23": "https://rubygems.org/gems/bundler/versions/2.3.23",
        "pkg:rubygems/bundler@2.3.23": "https://rubygems.org/gems/bundler/versions/2.3.23",
        "pkg:rubygems/package-name": "https://rubygems.org/gems/package-name",
        "pkg:bitbucket/birkenfeld/pygments-main": "https://bitbucket.org/birkenfeld/pygments-main",
        "pkg:bitbucket/birkenfeld/pygments-main@244fd47e07d1014f0aed9c": "https://bitbucket.org/birkenfeld/pygments-main",
        "pkg:bitbucket/birkenfeld/pygments-main@master#views": "https://bitbucket.org/birkenfeld/pygments-main",
        "pkg:bitbucket/birkenfeld": None,
        "pkg:gitlab/tg1999/firebase@master": "https://gitlab.com/tg1999/firebase",
        "pkg:gitlab/tg1999/firebase@1a122122#views": "https://gitlab.com/tg1999/firebase",
        "pkg:gitlab/tg1999/firebase": "https://gitlab.com/tg1999/firebase",
        "pkg:gitlab/tg1999": None,
        "pkg:gitlab/hoppr/hoppr@v1.11.1-dev.2": "https://gitlab.com/hoppr/hoppr",
        "pkg:pypi/sortedcontainers": "https://pypi.org/project/sortedcontainers/",
        "pkg:pypi/sortedcontainers@2.4.0": "https://pypi.org/project/sortedcontainers/2.4.0/",
        "pkg:pypi/packageurl_python": "https://pypi.org/project/packageurl-python/",
        "pkg:composer/psr/log": "https://packagist.org/packages/psr/log",
        "pkg:composer/psr/log@1.1.3": "https://packagist.org/packages/psr/log#1.1.3",
        "pkg:npm/is-npm": "https://www.npmjs.com/package/is-npm",
        "pkg:npm/@clayui/tooltip@3.1.0": "https://www.npmjs.com/package/@clayui/tooltip/v/3.1.0",
        "pkg:npm/%40clayui/tooltip@3.1.0": "https://www.npmjs.com/package/@clayui/tooltip/v/3.1.0",
        "pkg:npm/%40esbuild/freebsd-arm64@0.21.5": "https://www.npmjs.com/package/@esbuild/freebsd-arm64/v/0.21.5",
        "pkg:nuget/System.Text.Json": "https://www.nuget.org/packages/System.Text.Json",
        "pkg:nuget/System.Text.Json@6.0.6": "https://www.nuget.org/packages/System.Text.Json/6.0.6",
        "pkg:hackage/cli-extras": "https://hackage.haskell.org/package/cli-extras",
        "pkg:hackage/cli-extras@0.2.0.0": "https://hackage.haskell.org/package/cli-extras-0.2.0.0",
        "pkg:golang/xorm.io/xorm": "https://pkg.go.dev/xorm.io/xorm",
        "pkg:golang/xorm.io/xorm@v0.8.2": "https://pkg.go.dev/xorm.io/xorm@v0.8.2",
        "pkg:golang/gopkg.in/ldap.v3@v3.1.0": "https://pkg.go.dev/gopkg.in/ldap.v3@v3.1.0",
        "pkg:cocoapods/AFNetworking@4.0.1": "https://cocoapods.org/pods/AFNetworking",
        "pkg:cocoapods/MapsIndoors@3.24.0": "https://cocoapods.org/pods/MapsIndoors",
        "pkg:maven/org.apache.commons/commons-io@1.3.2": "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2",
        "pkg:maven/org.apache.commons/commons-io@1.3.2?repository_url=https://repo1.maven.org/maven2": "https://repo1.maven.org/maven2/org/apache/commons/commons-io/1.3.2",
    }

    for purl, url in purls_url.items():
        assert url == purl2url.get_repo_url(purl)


def test_purl2url_get_download_url():
    purls_url = {
        # Generated
        "pkg:cargo/rand@0.7.2": "https://crates.io/api/v1/crates/rand/0.7.2/download",
        "pkg:gem/bundler@2.3.23": "https://rubygems.org/downloads/bundler-2.3.23.gem",
        "pkg:npm/is-npm@1.0.0": "https://registry.npmjs.org/is-npm/-/is-npm-1.0.0.tgz",
        "pkg:npm/@clayui/tooltip@3.1.0": "https://registry.npmjs.org/@clayui/tooltip/-/tooltip-3.1.0.tgz",
        "pkg:npm/%40clayui/tooltip@3.1.0": "https://registry.npmjs.org/@clayui/tooltip/-/tooltip-3.1.0.tgz",
        "pkg:npm/%40esbuild/freebsd-arm64@0.21.5": "https://registry.npmjs.org/@esbuild/freebsd-arm64/-/freebsd-arm64-0.21.5.tgz",
        "pkg:hackage/cli-extras@0.2.0.0": "https://hackage.haskell.org/package/cli-extras-0.2.0.0/cli-extras-0.2.0.0.tar.gz",
        "pkg:nuget/System.Text.Json@6.0.6": "https://www.nuget.org/api/v2/package/System.Text.Json/6.0.6",
        "pkg:github/nexb/scancode-toolkit@3.1.1?version_prefix=v": "https://github.com/nexb/scancode-toolkit/archive/v3.1.1.tar.gz",
        "pkg:github/StonyShi/reactor-netty-jersey@ac525d91ff1724395640531df08e3e4eabef207d": "https://github.com/stonyshi/reactor-netty-jersey/archive/ac525d91ff1724395640531df08e3e4eabef207d.tar.gz",
        "pkg:bitbucket/robeden/trove@3.0.3": "https://bitbucket.org/robeden/trove/get/3.0.3.tar.gz",
        "pkg:bitbucket/robeden/trove@3.0.3?version_prefix=v": "https://bitbucket.org/robeden/trove/get/v3.0.3.tar.gz",
        "pkg:gitlab/tg1999/firebase@1a122122": "https://gitlab.com/tg1999/firebase/-/archive/1a122122/firebase-1a122122.tar.gz",
        "pkg:gitlab/tg1999/firebase@1a122122?version_prefix=v": "https://gitlab.com/tg1999/firebase/-/archive/v1a122122/firebase-v1a122122.tar.gz",
        "pkg:gitlab/hoppr/hoppr@v1.11.1-dev.2": "https://gitlab.com/hoppr/hoppr/-/archive/v1.11.1-dev.2/hoppr-v1.11.1-dev.2.tar.gz",
        "pkg:maven/org.apache.commons/commons-io@1.3.2": "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2/commons-io-1.3.2.jar",
        "pkg:maven/org.apache.commons/commons-io@1.3.2?repository_url=https://repo1.maven.org/maven2": "https://repo1.maven.org/maven2/org/apache/commons/commons-io/1.3.2/commons-io-1.3.2.jar",
        "pkg:maven/org.apache.commons/commons-io@1.3.2?type=pom": "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2/commons-io-1.3.2.pom",
        "pkg:maven/org.apache.commons/commons-math3@3.6.1?classifier=sources": "https://repo.maven.apache.org/maven2/org/apache/commons/commons-math3/3.6.1/commons-math3-3.6.1-sources.jar",
        "pkg:hex/plug@1.11.1": "https://repo.hex.pm/tarballs/plug-1.11.1.tar",
        "pkg:golang/xorm.io/xorm@v0.8.2": "https://proxy.golang.org/xorm.io/xorm/@v/v0.8.2.zip",
        "pkg:golang/gopkg.in/ldap.v3@v3.1.0": "https://proxy.golang.org/gopkg.in/ldap.v3/@v/v3.1.0.zip",
        "pkg:golang/example.com/M.v3@v3.1.0": "https://proxy.golang.org/example.com/!m.v3/@v/v3.1.0.zip",
        "pkg:golang/golang.org/x/oauth2@0.29.0": "https://proxy.golang.org/golang.org/x/oauth2/@v/v0.29.0.zip",
        "pkg:pub/http@0.13.3": "https://pub.dev/api/archives/http-0.13.3.tar.gz",
        "pkg:swift/github.com/Alamofire/Alamofire@5.4.3": "https://github.com/Alamofire/Alamofire/archive/5.4.3.zip",
        "pkg:swift/github.com/RxSwiftCommunity/RxFlow@2.12.4": "https://github.com/RxSwiftCommunity/RxFlow/archive/2.12.4.zip",
        "pkg:luarocks/luasocket@3.1.0-1": "https://luarocks.org/luasocket-3.1.0-1.src.rock",
        "pkg:luarocks/hisham/luafilesystem@1.8.0-1": "https://luarocks.org/luafilesystem-1.8.0-1.src.rock",
        "pkg:conda/absl-py@0.4.1?build=py36h06a4308_0&channel=main&subdir=linux-64&type=tar.bz2": "https://repo.anaconda.com/pkgs/main/linux-64/absl-py-0.4.1-py36h06a4308_0.tar.bz2",
        "pkg:alpm/arch/pacman@6.0.1-1?arch=x86_64": "https://archive.archlinux.org/packages/p/pacman/pacman-6.0.1-1-x86_64.pkg.tar.zst",
        "pkg:deb/debian/attr@1:2.4.48-6?arch=amd64": "https://deb.debian.org/debian/pool/main/a/attr/attr_2.4.48-6_amd64.deb",
        "pkg:deb/debian/attr@1:2.4.48-6?arch=amd64&repository_url=http://archive.debian.org/debian": "http://archive.debian.org/debian/pool/main/a/attr/attr_2.4.48-6_amd64.deb",
        "pkg:apk/acct@6.6.4-r0?arch=x86&alpine_version=v3.11&repo=main": "https://dl-cdn.alpinelinux.org/alpine/v3.11/main/x86/acct-6.6.4-r0.apk",
        # From `download_url` qualifier
        "pkg:github/yarnpkg/yarn@1.3.2?download_url=https://github.com/yarnpkg/yarn/releases/download/v1.3.2/yarn-v1.3.2.tar.gz&version_prefix=v": "https://github.com/yarnpkg/yarn/releases/download/v1.3.2/yarn-v1.3.2.tar.gz",
        "pkg:generic/lxc-master.tar.gz?download_url=https://salsa.debian.org/lxc-team/lxc/-/archive/master/lxc-master.tar.gz": "https://salsa.debian.org/lxc-team/lxc/-/archive/master/lxc-master.tar.gz",
        "pkg:generic/code.google.com/android-notifier?download_url=https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/android-notifier/android-notifier-desktop-0.5.1-1.i386.rpm": "https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/android-notifier/android-notifier-desktop-0.5.1-1.i386.rpm",
        "pkg:bitbucket/robeden/trove?download_url=https://bitbucket.org/robeden/trove/downloads/trove-3.0.3.zip": "https://bitbucket.org/robeden/trove/downloads/trove-3.0.3.zip",
        "pkg:sourceforge/zclasspath?download_url=http://master.dl.sourceforge.net/project/zclasspath/maven2/org/zclasspath/zclasspath/1.5/zclasspath-1.5.jar": "http://master.dl.sourceforge.net/project/zclasspath/maven2/org/zclasspath/zclasspath/1.5/zclasspath-1.5.jar",
        "pkg:pypi/aboutcode-toolkit@3.4.0rc1?download_url=https://files.pythonhosted.org/packages/87/44/0fa8e9d0cccb8eb86fc1b5170208229dc6d6e9fd6e57ea1fe19cbeea68f5/aboutcode_toolkit-3.4.0rc1-py2.py3-none-any.whl": "https://files.pythonhosted.org/packages/87/44/0fa8e9d0cccb8eb86fc1b5170208229dc6d6e9fd6e57ea1fe19cbeea68f5/aboutcode_toolkit-3.4.0rc1-py2.py3-none-any.whl",
        # Not-supported
        "pkg:github/tg1999/fetchcode": None,
        "pkg:cargo/abc": None,
        "pkg:rubygems/package-name": None,
        "pkg:bitbucket/birkenfeld": None,
        "pkg:pypi/sortedcontainers@2.4.0": None,
        "pkg:composer/psr/log@1.1.3": None,
    }

    for purl, url in purls_url.items():
        assert url == purl2url.get_download_url(purl)


def test_purl2url_get_inferred_urls():
    purls_url = {
        "pkg:cargo/rand@0.7.2": [
            "https://crates.io/crates/rand/0.7.2",
            "https://crates.io/api/v1/crates/rand/0.7.2/download",
        ],
        "pkg:gem/bundler@2.3.23": [
            "https://rubygems.org/gems/bundler/versions/2.3.23",
            "https://rubygems.org/downloads/bundler-2.3.23.gem",
        ],
        "pkg:npm/is-npm@1.0.0": [
            "https://www.npmjs.com/package/is-npm/v/1.0.0",
            "https://registry.npmjs.org/is-npm/-/is-npm-1.0.0.tgz",
        ],
        "pkg:npm/%40clayui/tooltip@3.1.0": [
            "https://www.npmjs.com/package/@clayui/tooltip/v/3.1.0",
            "https://registry.npmjs.org/@clayui/tooltip/-/tooltip-3.1.0.tgz",
        ],
        "pkg:hackage/cli-extras@0.2.0.0": [
            "https://hackage.haskell.org/package/cli-extras-0.2.0.0",
            "https://hackage.haskell.org/package/cli-extras-0.2.0.0/cli-extras-0.2.0.0.tar.gz",
        ],
        "pkg:nuget/System.Text.Json@6.0.6": [
            "https://www.nuget.org/packages/System.Text.Json/6.0.6",
            "https://www.nuget.org/api/v2/package/System.Text.Json/6.0.6",
        ],
        "pkg:cargo/abc": ["https://crates.io/crates/abc"],
        "pkg:github/tg1999/fetchcode": ["https://github.com/tg1999/fetchcode"],
        "pkg:gitlab/tg1999/firebase@1a122122": [
            "https://gitlab.com/tg1999/firebase",
            "https://gitlab.com/tg1999/firebase/-/archive/1a122122/firebase-1a122122.tar.gz",
        ],
        "pkg:pypi/sortedcontainers@2.4.0": ["https://pypi.org/project/sortedcontainers/2.4.0/"],
        "pkg:cocoapods/AFNetworking@4.0.1": ["https://cocoapods.org/pods/AFNetworking"],
        "pkg:composer/psr/log@1.1.3": ["https://packagist.org/packages/psr/log#1.1.3"],
        "pkg:rubygems/package-name": ["https://rubygems.org/gems/package-name"],
        "pkg:maven/org.apache.commons/commons-io@1.3.2": [
            "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2",
            "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2/commons-io-1.3.2.jar",
        ],
        "pkg:bitbucket/birkenfeld": [],
    }

    for purl, url in purls_url.items():
        assert url == purl2url.get_inferred_urls(purl)


def test_purl2url_get_repo_url_with_invalid_purls():
    purls = [
        "pkg:github",
        "pkg:cargo",
        "pkg:gem",
        "pkg:bitbucket",
        "pkg:gitlab",
        None,
    ]

    for purl in purls:
        with pytest.raises(Exception) as e_info:
            purl2url.get_repo_url(purl)
            assert "Invalid PURL" == e_info


def test_purl2url_controlled_conversion_with_local_registered_rules():
    from packageurl.contrib import purl2url

    def build_local_maven_download_url(purl):
        purl_data = purl2url.PackageURL.from_string(purl)
        namespace = purl_data.namespace
        name = purl_data.name
        version = purl_data.version
        repository_url = purl_data.qualifiers.get("repository_url")
        if not (namespace and name and version and repository_url):
            return
        namespace = namespace.replace(".", "/")
        return f"{repository_url}/{namespace}/{name}/{version}/{name}-{version}.jar"

    def build_local_npm_download_url(purl):
        purl_data = purl2url.PackageURL.from_string(purl)
        name = purl_data.name
        version = purl_data.version
        if not (name and version):
            return
        return f"https://mirror.example.com/npm/{name}/{version}/{name}-{version}.tgz"

    purl2url.register_conversion("pkg:maven/local-.*", build_local_maven_download_url)
    try:
        scope = purl2url.RepositoryScope(
            "https://mirror.example.com/maven2",
            aliases=("https://mirror.example.com/npm",),
        )

        purl = (
            "pkg:maven/local-org.example/thing@1.0"
            "?repository_url=https://mirror.example.com/maven2"
        )
        result = purl2url.get_controlled_download_url(purl, scope)
        assert result.url == (
            "https://mirror.example.com/maven2/local-org/example/thing/1.0/thing-1.0.jar"
        )
        assert result.coordinates_status == purl2url.ConversionStatus.APPROVED
        assert result.download_status == purl2url.ConversionStatus.APPROVED
        assert result.coordinates.rule == "pkg:maven/local-.*"
        assert result.coordinates.source == purl2url.URLSource.RULE

        purl_without_repository = "pkg:maven/local-org.example/thing@1.0"
        result = purl2url.get_controlled_download_url(purl_without_repository, scope)
        assert result.url is None
        assert result.coordinates_status == purl2url.ConversionStatus.REJECTED
        assert result.download_status == purl2url.ConversionStatus.REJECTED
        assert result.download.reason == "no download target"
    finally:
        purl2url.unregister_conversion("pkg:maven/local-.*")

    purl2url.register_conversion("pkg:npm/local-.*", build_local_npm_download_url)
    try:
        scope = purl2url.RepositoryScope("https://mirror.example.com/npm")
        result = purl2url.get_controlled_download_url("pkg:npm/local-thing@1.0", scope)
        assert result.url == "https://mirror.example.com/npm/local-thing/1.0/local-thing-1.0.tgz"
        assert result.coordinates_status == purl2url.ConversionStatus.APPROVED
        assert result.download_status == purl2url.ConversionStatus.APPROVED
        assert result.coordinates.rule == "pkg:npm/local-.*"
    finally:
        purl2url.unregister_conversion("pkg:npm/local-.*")


def test_purl2url_controlled_conversion_keeps_coordinates_and_download_apart():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com")
    purl = (
        "pkg:maven/org.example/thing@1.0"
        "?repository_url=https://mirror.example.com/maven2"
        "&download_url=https://elsewhere.example.com/thing-1.0.jar"
    )
    result = purl2url.get_controlled_download_url(purl, scope)
    assert result.coordinates.url == "https://mirror.example.com/maven2/org/example/thing/1.0"
    assert result.url == (
        "https://mirror.example.com/maven2/org/example/thing/1.0/thing-1.0.jar"
    )
    assert result.coordinates_status == purl2url.ConversionStatus.APPROVED
    assert result.download_status == purl2url.ConversionStatus.APPROVED


def test_purl2url_controlled_conversion_reports_out_of_scope_target():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com/maven2")
    purl = (
        "pkg:maven/org.example/thing@1.0"
        "?repository_url=https://mirror.example.com/maven2"
        "&download_url=https://elsewhere.example.com/thing-1.0.jar"
    )
    result = purl2url.get_controlled_download_url(purl, scope)
    assert result.coordinates_status == purl2url.ConversionStatus.APPROVED
    # The rule still has enough coordinates to build a target from the purl's
    # repository mapping, so the explicit download_url qualifier is kept as
    # provenance but does not bypass the rule output.
    assert result.download_status == purl2url.ConversionStatus.APPROVED
    assert result.download.source == purl2url.URLSource.RULE
    assert result.download.candidate_url == (
        "https://mirror.example.com/maven2/org/example/thing/1.0/thing-1.0.jar"
    )

    outside_scope = purl2url.RepositoryScope("https://mirror.example.com/other")
    result = purl2url.get_controlled_download_url(purl, outside_scope)
    assert result.coordinates_status == purl2url.ConversionStatus.OUT_OF_SCOPE
    assert result.download_status == purl2url.ConversionStatus.OUT_OF_SCOPE
    assert result.url is None
    assert result.download.reason == "target not in approved scope"


def test_purl2url_controlled_conversion_explains_default_repository_fallback():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://repo.internal.example/maven2")
    purl = "pkg:maven/org.example/thing@1.0"
    result = purl2url.get_controlled_download_url(purl, scope)

    assert result.url is None
    assert result.coordinates_status == purl2url.ConversionStatus.OUT_OF_SCOPE
    assert result.download_status == purl2url.ConversionStatus.OUT_OF_SCOPE
    assert result.download.rule == "pkg:maven/.*"
    assert result.download.source == purl2url.URLSource.DEFAULT_REPOSITORY
    assert result.download.used_default_repository
    assert result.download.repository_url == "https://repo.maven.apache.org/maven2/"
    assert result.download.candidate_url == (
        "https://repo.maven.apache.org/maven2/org/example/thing/1.0/thing-1.0.jar"
    )
    assert result.download.reason == "default repository used: no usable repository mapping"

    maven_scope = purl2url.RepositoryScope("https://repo.maven.apache.org/maven2")
    result = purl2url.get_controlled_download_url(purl, maven_scope)
    assert result.url == "https://repo.maven.apache.org/maven2/org/example/thing/1.0/thing-1.0.jar"
    assert result.download_status == purl2url.ConversionStatus.APPROVED
    assert result.download.used_default_repository


def test_purl2url_controlled_conversion_falls_back_to_download_url_qualifier():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com")
    purl = "pkg:generic/thing?download_url=https://mirror.example.com/thing-1.0.tgz"
    result = purl2url.get_controlled_download_url(purl, scope)

    # A generic purl has no repository coordinates, so its coordinate target is
    # rejected, while the explicit download link is independently approved.
    assert result.coordinates_status == purl2url.ConversionStatus.REJECTED
    assert result.coordinates.reason == "no registered repository rule"
    assert result.download_status == purl2url.ConversionStatus.APPROVED
    assert result.url == "https://mirror.example.com/thing-1.0.tgz"
    assert result.download.source == purl2url.URLSource.DOWNLOAD_URL_QUALIFIER
    assert result.download.rule is None


def test_purl2url_controlled_conversion_rejects_insufficient_target_evidence():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com/npm")
    purl = "pkg:npm/local-thing"
    result = purl2url.get_controlled_download_url(purl, scope)

    assert result.url is None
    assert result.coordinates_status == purl2url.ConversionStatus.OUT_OF_SCOPE
    assert result.download_status == purl2url.ConversionStatus.REJECTED
    assert result.download.candidate_url is None
    assert result.download.rule is None
    assert result.download.reason == "no download target"


def test_purl2url_controlled_conversion_requires_scope():
    from packageurl.contrib import purl2url

    purl = "pkg:maven/org.example/thing@1.0"
    result = purl2url.get_controlled_download_url(purl, purl2url.RepositoryScope())

    assert result.url is None
    assert result.coordinates_status == purl2url.ConversionStatus.REJECTED
    assert result.download_status == purl2url.ConversionStatus.REJECTED
    assert result.download.reason == "no approved repository scope"


def test_purl2url_repository_scope_boundaries():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com/maven2")
    assert scope.is_within_scope("https://mirror.example.com/maven2/org/example")
    assert scope.is_within_scope("https://mirror.example.com/maven2")
    assert not scope.is_within_scope("https://mirror.example.com/maven2evil/org")
    assert not scope.is_within_scope("http://mirror.example.com/maven2/org")
    assert not scope.is_within_scope("https://mirror.example.com.evil/maven2/org")

    scoped_with_alias = purl2url.RepositoryScope(
        "https://mirror.example.com/maven2",
        aliases=("https://cdn.example.net/maven2",),
    )
    assert scoped_with_alias.is_within_scope("https://cdn.example.net/maven2/org/example")
    assert not scoped_with_alias.is_within_scope("https://cdn.example.net.evil/maven2/org/example")


def test_purl2url_controlled_mode_keeps_plain_offline_inference():
    from packageurl.contrib import purl2url

    purl = "pkg:maven/org.apache.commons/commons-io@1.3.2"
    assert purl2url.get_repo_url(purl) == (
        "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2"
    )
    assert purl2url.get_download_url(purl) == (
        "https://repo.maven.apache.org/maven2/org/apache/commons/commons-io/1.3.2"
        "/commons-io-1.3.2.jar"
    )
    assert purl2url.get_repo_url(purl, scope=purl2url.RepositoryScope("https://mirror.example.com"))
    assert purl2url.get_download_url(purl, scope=purl2url.RepositoryScope("https://mirror.example.com"))


def test_purl2url_controlled_conversions_can_use_isolated_routers():
    from packageurl.contrib import purl2url
    from packageurl.contrib import route

    local_repo_router = route.Router()
    local_download_router = route.Router()

    def build_local_thing_repo_url(purl):
        purl_data = purl2url.PackageURL.from_string(purl)
        if purl_data.type != "thing":
            return
        return (
            f"https://mirror.example.org/thing/"
            f"{purl_data.namespace}/{purl_data.name}/{purl_data.version}"
        )

    def build_local_thing_download_url(purl):
        purl_data = purl2url.PackageURL.from_string(purl)
        if not purl_data.version:
            return
        return (
            f"https://mirror.example.org/thing/"
            f"{purl_data.name}-{purl_data.version}.tgz"
        )

    purl2url.register_conversion(
        "pkg:thing/.*",
        build_local_thing_repo_url,
        repo_router=local_repo_router,
        download_router=local_download_router,
        download=False,
    )
    purl2url.register_conversion(
        "pkg:thing/.*",
        build_local_thing_download_url,
        repo_router=local_repo_router,
        download_router=local_download_router,
        repo=False,
    )

    scope = purl2url.RepositoryScope("https://mirror.example.org/thing")
    conversion = purl2url.get_controlled_download_url(
        "pkg:thing/ns/name@1.0",
        scope,
        repo_router=local_repo_router,
        download_router=local_download_router,
    )
    assert conversion.coordinates.rule == "pkg:thing/.*"
    assert conversion.coordinates.source == purl2url.URLSource.DEFAULT_REPOSITORY
    assert conversion.coordinates_status == purl2url.ConversionStatus.APPROVED
    assert conversion.download.url == "https://mirror.example.org/thing/name-1.0.tgz"
    assert conversion.download_status == purl2url.ConversionStatus.APPROVED

    assert not local_repo_router.is_routable("pkg:maven/org.example/thing@1.0")
    assert local_repo_router.resolve_rule("pkg:thing/ns/name@1.0").endpoint is (
        build_local_thing_repo_url
    )
    assert local_download_router.resolve_rule("pkg:thing/ns/name@1.0").endpoint is (
        build_local_thing_download_url
    )


def test_purl2url_controlled_download_keeps_download_url_as_provenance():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.org")
    purl = (
        "pkg:generic/thing-1.0.tgz"
        "?download_url=https://mirror.example.org/thing-1.0.tgz"
    )
    result = purl2url.get_controlled_download_url(purl, scope)

    assert result.coordinates_status == purl2url.ConversionStatus.REJECTED
    assert result.download_status == purl2url.ConversionStatus.APPROVED
    assert result.download.rule is None
    assert result.download.source == purl2url.URLSource.DOWNLOAD_URL_QUALIFIER
    assert result.download.candidate_url == "https://mirror.example.org/thing-1.0.tgz"
    assert result.url == "https://mirror.example.org/thing-1.0.tgz"


def test_purl2url_repository_scope_rejects_path_traversal():
    from packageurl.contrib import purl2url

    scope = purl2url.RepositoryScope("https://mirror.example.com/maven2")
    assert not scope.is_within_scope("https://mirror.example.com/maven2/../other/evil")
    assert not scope.is_within_scope("https://mirror.example.com/maven2/%2e%2e/other/evil")
