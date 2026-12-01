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

from dataclasses import dataclass
from enum import Enum
from typing import Optional
from urllib.parse import unquote
from urllib.parse import urlsplit

from packageurl import PackageURL
from packageurl.contrib.route import NoRouteAvailable
from packageurl.contrib.route import Router
from packageurl.validate import DEFINITIONS_BY_TYPE

DEFAULT_MAVEN_REPOSITORY = "https://repo.maven.apache.org/maven2"


def get_repo_download_url_by_package_type(
    type, namespace, name, version, archive_extension="tar.gz"
):
    """
    Return the download URL for a hosted git repository given a package type
    or None.
    """
    if archive_extension not in ("zip", "tar.gz"):
        raise ValueError("Only zip and tar.gz extensions are supported")

    download_url_by_type = {
        "github": f"https://github.com/{namespace}/{name}/archive/{version}.{archive_extension}",
        "bitbucket": f"https://bitbucket.org/{namespace}/{name}/get/{version}.{archive_extension}",
        "gitlab": f"https://gitlab.com/{namespace}/{name}/-/archive/{version}/{name}-{version}.{archive_extension}",
    }
    return download_url_by_type.get(type)


repo_router = Router()
download_router = Router()


def _get_url_from_router(router, purl):
    if purl:
        try:
            return router.process(purl)
        except NoRouteAvailable:
            return


def get_repo_url(purl, scope=None, repository_urls=None, aliases=()):
    """
    Return a repository URL inferred from the `purl` string.

    When `scope`, `repository_urls` or `aliases` are provided, return a
    ConversionTarget from the controlled conversion instead.
    """
    if scope is not None or repository_urls is not None or aliases:
        return get_controlled_repo_url(
            purl, scope=scope, repository_urls=repository_urls, aliases=aliases
        )

    return _get_url_from_router(repo_router, purl)


def get_download_url(purl, scope=None, repository_urls=None, aliases=()):
    """
    Return a download URL inferred from the `purl` string.

    When `scope`, `repository_urls` or `aliases` are provided, return a
    ControlledConversion from the controlled conversion instead.
    """
    if scope is not None or repository_urls is not None or aliases:
        return get_controlled_download_url(
            purl, scope=scope, repository_urls=repository_urls, aliases=aliases
        )

    download_url = _get_url_from_router(download_router, purl)
    if download_url:
        return download_url

    # Fallback on the `download_url` qualifier when available.
    purl_data = PackageURL.from_string(purl)
    return purl_data.qualifiers.get("download_url", None)


def get_inferred_urls(purl):
    """
    Return all inferred URLs (repo, download) from the `purl` string.
    """
    url_functions = (
        get_repo_url,
        get_download_url,
    )

    inferred_urls = []
    for url_func in url_functions:
        url = url_func(purl)
        if url:
            inferred_urls.append(url)

    return inferred_urls


def register_conversion(
    pattern,
    endpoint,
    repo=True,
    download=True,
    repo_router=repo_router,
    download_router=download_router,
):
    """
    Register a conversion `endpoint` for `pattern` on the local conversion
    routers.

    `endpoint` is a callable accepting a purl string and returning a URL. By
    default it is registered on both the repository and download routers, so
    controlled conversions can explain the same rule for coordinates and
    download links. Pass `repo=False` or `download=False` to register on only
    one router. Pass explicit `repo_router` and `download_router` values to
    register on local routers instead of the process-wide defaults.
    """
    if repo:
        repo_router.append(pattern, endpoint)
    if download:
        download_router.append(pattern, endpoint)


def unregister_conversion(
    pattern, repo=True, download=True, repo_router=repo_router, download_router=download_router
):
    """
    Remove a conversion registered with `register_conversion`.
    """
    if repo:
        repo_router.remove(pattern)
    if download:
        download_router.remove(pattern)


class ConversionStatus(str, Enum):
    """
    Status of a controlled conversion target.

    APPROVED: the target is known and within the approved repository scope.
    OUT_OF_SCOPE: the target is known but outside the approved repository scope.
    REJECTED: there is not enough evidence to reach an approved target.
    """

    APPROVED = "approved"
    OUT_OF_SCOPE = "out-of-scope"
    REJECTED = "rejected"


class URLSource(str, Enum):
    """
    Where a conversion target comes from.

    RULE: a registered conversion rule built the URL.
    DEFAULT_REPOSITORY: the rule used the default public repository of the purl
    type instead of a repository mapping carried by the purl.
    DOWNLOAD_URL_QUALIFIER: the URL was read from the `download_url` qualifier.
    """

    RULE = "rule"
    DEFAULT_REPOSITORY = "default-repository"
    DOWNLOAD_URL_QUALIFIER = "download_url-qualifier"


class RepositoryScope:
    """
    An approved repository scope made of one or more repository base URLs.

    A candidate target is within this scope when its scheme, host and port match
    one of the base URLs and its path is at or below the base URL path. Only
    repository URLs are accepted: no credentials, query or fragment. A host that
    merely starts with an approved host is not within scope; additional approved
    mirrors must be added explicitly with `aliases`.
    """

    def __init__(self, *repository_urls, aliases=()):
        urls = list(repository_urls) + list(aliases)
        self.repository_urls = tuple(url for url in urls if url)

    def __repr__(self):
        return f"RepositoryScope({', '.join(self.repository_urls)!r})"

    def __iter__(self):
        return iter(self.repository_urls)

    def __len__(self):
        return len(self.repository_urls)

    def __bool__(self):
        return bool(self.repository_urls)

    def is_within_scope(self, target_url):
        """
        Return True if `target_url` is within this approved repository scope.
        """
        if not target_url:
            return False

        return any(_is_same_or_below(target_url, base_url) for base_url in self.repository_urls)


def _split_repository_url(url):
    """
    Return a (scheme, host, port, path) tuple for a repository `url` or None if
    the URL has no scheme or host, credentials, query or fragment.

    A target containing a path traversal segment is not a repository URL since
    it could otherwise escape an approved base path that only matches its
    prefix.
    """
    if not url:
        return

    parsed = urlsplit(url.strip())
    if not parsed.scheme or not parsed.hostname:
        return

    if parsed.username is not None or parsed.password is not None:
        return

    if parsed.query or parsed.fragment:
        return

    path = parsed.path.rstrip("/")
    segments = [unquote(segment) for segment in path.split("/")]
    if ".." in segments:
        return

    port = parsed.port or ""  # may raise ValueError for an invalid port
    return parsed.scheme.lower(), parsed.hostname.lower(), port, path


def _is_same_or_below(target_url, base_url):
    """
    Return True if `target_url` has the same scheme, host and port as
    `base_url` and a path at or below the base URL path.
    """
    try:
        target = _split_repository_url(target_url)
        base = _split_repository_url(base_url)
    except ValueError:
        return False

    if not target or not base:
        return False

    if target[:3] != base[:3]:
        return False

    if not base[3]:
        return True

    return target[3] == base[3] or target[3].startswith(base[3] + "/")


def _repository_url_is_usable(url):
    """
    Return True if a `repository_url` qualifier value can be used as a target.
    """
    try:
        return bool(_split_repository_url(url))
    except ValueError:
        return False


def _default_repository_url(purl_data):
    """
    Return the default repository URL of the purl type or None.
    """
    type_definition = DEFINITIONS_BY_TYPE.get(purl_data.type)
    if not type_definition:
        return

    return getattr(type_definition, "default_repository_url", None)


@dataclass
class ConversionTarget:
    """
    A coordinate or download target and how it was selected.

    `url` is only set when `status` is APPROVED. `candidate_url` keeps the
    inferred target for audit even when it is rejected or out of scope.
    `rule` is the registered rule pattern that matched the purl, if any.
    `repository_url` is the repository mapping used by this target, if known.
    """

    url: Optional[str] = None
    candidate_url: Optional[str] = None
    status: ConversionStatus = ConversionStatus.REJECTED
    source: Optional[URLSource] = None
    rule: Optional[str] = None
    repository_url: Optional[str] = None
    reason: Optional[str] = None

    @property
    def within_scope(self):
        """
        Return True if this target is within the approved repository scope.
        """
        return self.status == ConversionStatus.APPROVED

    @property
    def used_default_repository(self):
        """
        Return True if this target used the default repository of the purl type.
        """
        return self.source == URLSource.DEFAULT_REPOSITORY

    def to_dict(self):
        """
        Return a dict of this target.
        """
        return {
            "url": self.url,
            "candidate_url": self.candidate_url,
            "status": self.status.value,
            "source": self.source.value if self.source else None,
            "rule": self.rule,
            "repository_url": self.repository_url,
            "reason": self.reason,
        }


@dataclass
class ControlledConversion:
    """
    The result of a controlled conversion.

    The repository coordinates and the actual download link are deliberately
    kept apart: `coordinates` is the target derived from the purl coordinates,
    while `download` is the target inferred with the same priority as
    `get_download_url`, including the `download_url` qualifier.

    Each target carries its own status, rule, source, candidate URL and reason.
    `url` is only set when the download target is approved.
    """

    purl: str
    coordinates: ConversionTarget
    download: ConversionTarget

    @property
    def url(self):
        """
        Return the approved download URL or None.
        """
        return self.download.url

    @property
    def status(self):
        """
        Return the status of the download target.
        """
        return self.download.status

    @property
    def coordinates_status(self):
        return self.coordinates.status

    @property
    def download_status(self):
        return self.download.status

    @property
    def within_scope(self):
        """
        Return True if the download target is within the approved scope.
        """
        return self.download.within_scope

    def to_dict(self):
        """
        Return a dict of this controlled conversion.
        """
        return {
            "purl": self.purl,
            "url": self.url,
            "status": self.status.value,
            "coordinates_status": self.coordinates_status.value,
            "download_status": self.download_status.value,
            "coordinates": self.coordinates.to_dict(),
            "download": self.download.to_dict(),
        }


def get_controlled_repo_url(
    purl,
    scope=None,
    repository_urls=None,
    aliases=(),
    repo_router=repo_router,
    download_router=download_router,
):
    """
    Return the repository coordinates of `purl` as a ConversionTarget within
    the approved repository scope.

    `scope` is a RepositoryScope. For convenience, `repository_urls` and
    `aliases` can be provided instead and are turned into a RepositoryScope.
    Without a scope, the coordinates are not approved. Pass local routers to
    use isolated conversion rules.
    """
    scope = _resolve_scope(scope, repository_urls, aliases)
    purl_data = _parse_purl(purl)
    if not purl_data:
        return _rejected_target("invalid purl")

    return _get_coordinates_target(purl_data, scope, repo_router, download_router)


def get_controlled_download_url(
    purl,
    scope=None,
    repository_urls=None,
    aliases=(),
    repo_router=repo_router,
    download_router=download_router,
):
    """
    Return the download link of `purl` as a ControlledConversion within the
    approved repository scope.

    Existing `get_repo_url` and `get_download_url` calls keep returning plain
    strings when no scope is provided. This controlled variant reports which
    registered rule was used, whether the default repository was used, and
    whether each target is within the approved scope. The purl's own
    `download_url` qualifier is preserved as provenance but only approved as a
    link when it is within the scope. Pass local routers to use isolated
    conversion rules.
    """
    scope = _resolve_scope(scope, repository_urls, aliases)
    purl_data = _parse_purl(purl)
    if not purl_data:
        rejected = _rejected_target("invalid purl")
        return ControlledConversion(purl=str(purl or ""), coordinates=rejected, download=rejected)

    coordinates = _get_coordinates_target(purl_data, scope, repo_router, download_router)
    download = _get_download_target(purl_data, scope, download_router)

    return ControlledConversion(
        purl=purl_data.to_string(), coordinates=coordinates, download=download
    )


def get_controlled_urls(
    purl,
    scope=None,
    repository_urls=None,
    aliases=(),
    repo_router=repo_router,
    download_router=download_router,
):
    """
    Return the coordinates and download ConversionTargets of `purl` from a
    controlled conversion.
    """
    conversion = get_controlled_download_url(
        purl,
        scope=scope,
        repository_urls=repository_urls,
        aliases=aliases,
        repo_router=repo_router,
        download_router=download_router,
    )
    return conversion.coordinates, conversion.download


def _resolve_scope(scope, repository_urls, aliases):
    if scope is not None:
        return scope

    urls = list(repository_urls or ())
    return RepositoryScope(*urls, aliases=aliases)


def _parse_purl(purl):
    try:
        return PackageURL.from_string(purl)
    except (AttributeError, TypeError, ValueError):
        return


def _resolve_rule(router, purl):
    """
    Return the rule used for a controlled conversion.

    Later registrations take precedence over earlier ones, so callers can
    register a local mirror rule without having to remove a broader built-in
    rule. Rules added with the same pattern are deduplicated by `Router`.
    """
    try:
        candidates = router.resolve_rules(purl)
    except NoRouteAvailable:
        return

    return candidates[-1] if candidates else None


def _run_rule(rule, purl_data):
    """
    Return the URL produced by `rule` for `purl_data` or None.
    """
    try:
        return rule.endpoint(purl_data.to_string())
    except (NotImplementedError, TypeError, ValueError):
        return


def _get_coordinates_target(purl_data, scope, repo_router, download_router):
    """
    Return a ConversionTarget for the target derived from the purl coordinates,
    ignoring the `download_url` qualifier.
    """
    rule = _resolve_rule(repo_router, purl_data.to_string())
    if not rule:
        return _rejected_target("no registered repository rule")

    candidate_url = _run_rule(rule, _without_qualifier(purl_data, "download_url"))
    if candidate_url:
        return _target_from_rule_result(purl_data, scope, rule, candidate_url, "repository")

    # A repository rule may not be able to build a target on its own. Fall back
    # to the download rule without its `download_url` qualifier so coordinates
    # can still be explained separately from an explicit download link.
    download_rule = _resolve_rule(download_router, purl_data.to_string())
    if not download_rule:
        return _rejected_target("repository rule produced no target", rule=rule.pattern)

    candidate_url = _run_rule(download_rule, _without_qualifier(purl_data, "download_url"))
    if candidate_url:
        return _target_from_rule_result(
            purl_data, scope, download_rule, candidate_url, "repository"
        )

    return _rejected_target("conversion rules produced no target", rule=download_rule.pattern)


def _get_download_target(purl_data, scope, download_router):
    """
    Return a ConversionTarget for the download link, following the same priority
    as `get_download_url`: a rule output first, then the `download_url` qualifier.
    """
    rule = _resolve_rule(download_router, purl_data.to_string())
    candidate_url = _run_rule(rule, purl_data) if rule else None

    if candidate_url:
        return _target_from_rule_result(purl_data, scope, rule, candidate_url, "download")

    download_url = purl_data.qualifiers.get("download_url")
    if download_url:
        return _target_from_qualifier(purl_data, scope, download_url)

    reason = "no registered download rule" if not rule else "no download target"
    return _rejected_target(reason)


def _target_from_qualifier(purl_data, scope, candidate_url):
    repository_url = purl_data.qualifiers.get("repository_url")
    if repository_url and _repository_url_is_usable(repository_url):
        target_repository_url = repository_url
    else:
        target_repository_url = _default_repository_url(purl_data)

    return _build_target(
        candidate_url,
        scope,
        source=URLSource.DOWNLOAD_URL_QUALIFIER,
        repository_url=target_repository_url,
    )


def _target_from_rule_result(purl_data, scope, rule, candidate_url, kind):
    if not rule:
        return _rejected_target(f"no registered {kind} rule")
    if not candidate_url:
        return _rejected_target(f"{kind} rule produced no target", rule=rule.pattern)

    repository_url = _repository_mapping_for_target(purl_data, candidate_url)
    if repository_url:
        source = URLSource.RULE
        fallback_reason = None
    else:
        repository_url = _default_repository_url(purl_data)
        source = URLSource.DEFAULT_REPOSITORY
        fallback_reason = (
            "default repository used: no usable repository mapping"
            if not purl_data.qualifiers.get("repository_url")
            else "default repository used: repository mapping was not applied"
        )

    target = _build_target(
        candidate_url,
        scope,
        source=source,
        rule=rule.pattern,
        repository_url=repository_url,
    )
    if fallback_reason and target.status != ConversionStatus.REJECTED:
        target.reason = fallback_reason
    return target


def _repository_mapping_for_target(purl_data, candidate_url):
    """
    Return the repository URL that actually produced `candidate_url`, or None if
    the rule did not use a repository mapping carried by the purl.
    """
    repository_url = purl_data.qualifiers.get("repository_url")
    if repository_url and _repository_url_is_usable(repository_url):
        if _is_same_or_below(candidate_url, repository_url):
            return repository_url

    return


def _build_target(candidate_url, scope, source=None, rule=None, repository_url=None):
    target = ConversionTarget(
        candidate_url=candidate_url,
        source=source,
        rule=rule,
        repository_url=repository_url,
    )

    if not candidate_url:
        target.reason = "no target"
        return target

    if not scope:
        target.reason = "no approved repository scope"
        return target

    if scope.is_within_scope(candidate_url):
        target.url = candidate_url
        target.status = ConversionStatus.APPROVED
    else:
        target.status = ConversionStatus.OUT_OF_SCOPE
        target.reason = "target not in approved scope"

    return target


def _rejected_target(reason, rule=None):
    return ConversionTarget(status=ConversionStatus.REJECTED, reason=reason, rule=rule)


def _without_qualifier(purl_data, key):
    """
    Return a copy of `purl_data` without the `key` qualifier.
    """
    qualifiers = dict(purl_data.qualifiers)
    qualifiers.pop(key, None)
    return PackageURL(
        type=purl_data.type,
        namespace=purl_data.namespace,
        name=purl_data.name,
        version=purl_data.version,
        qualifiers=qualifiers,
        subpath=purl_data.subpath,
    )


# Backward compatibility
purl2url = get_repo_url
get_url = get_repo_url


@repo_router.route("pkg:cargo/.*")
def build_cargo_repo_url(purl):
    """
    Return a cargo repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://crates.io/crates/{name}/{version}"
    elif name:
        return f"https://crates.io/crates/{name}"


@repo_router.route("pkg:bitbucket/.*")
def build_bitbucket_repo_url(purl):
    """
    Return a bitbucket repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name

    if name and namespace:
        return f"https://bitbucket.org/{namespace}/{name}"


@repo_router.route("pkg:github/.*")
def build_github_repo_url(purl):
    """
    Return a github repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version
    qualifiers = purl_data.qualifiers

    if not (name and namespace):
        return

    repo_url = f"https://github.com/{namespace}/{name}"

    if version:
        version_prefix = qualifiers.get("version_prefix", "")
        repo_url = f"{repo_url}/tree/{version_prefix}{version}"

    return repo_url


@repo_router.route("pkg:gitlab/.*")
def build_gitlab_repo_url(purl):
    """
    Return a gitlab repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name

    if name and namespace:
        return f"https://gitlab.com/{namespace}/{name}"


@repo_router.route("pkg:(gem|rubygems)/.*")
def build_rubygems_repo_url(purl):
    """
    Return a rubygems repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://rubygems.org/gems/{name}/versions/{version}"
    elif name:
        return f"https://rubygems.org/gems/{name}"


@repo_router.route("pkg:cran/.*")
def build_cran_repo_url(purl):
    """
    Return a cran repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    return f"https://cran.r-project.org/src/contrib/{name}_{version}.tar.gz"


@repo_router.route("pkg:npm/.*")
def build_npm_repo_url(purl):
    """
    Return a npm repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version

    repo_url = "https://www.npmjs.com/package/"
    if namespace:
        repo_url += f"{namespace}/"

    repo_url += f"{name}"

    if version:
        repo_url += f"/v/{version}"

    return repo_url


@repo_router.route("pkg:pypi/.*")
def build_pypi_repo_url(purl):
    """
    Return a pypi repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = (purl_data.name or "").replace("_", "-")
    version = purl_data.version

    if name and version:
        return f"https://pypi.org/project/{name}/{version}/"
    elif name:
        return f"https://pypi.org/project/{name}/"


@repo_router.route("pkg:composer/.*")
def build_composer_repo_url(purl):
    """
    Return a composer repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version
    namespace = purl_data.namespace

    if name and version:
        return f"https://packagist.org/packages/{namespace}/{name}#{version}"
    elif name:
        return f"https://packagist.org/packages/{namespace}/{name}"


@repo_router.route("pkg:nuget/.*")
def build_nuget_repo_url(purl):
    """
    Return a nuget repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://www.nuget.org/packages/{name}/{version}"
    elif name:
        return f"https://www.nuget.org/packages/{name}"


@repo_router.route("pkg:hackage/.*")
def build_hackage_repo_url(purl):
    """
    Return a hackage repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://hackage.haskell.org/package/{name}-{version}"
    elif name:
        return f"https://hackage.haskell.org/package/{name}"


@repo_router.route("pkg:golang/.*")
def build_golang_repo_url(purl):
    """
    Return a golang repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://pkg.go.dev/{namespace}/{name}@{version}"
    elif name:
        return f"https://pkg.go.dev/{namespace}/{name}"


@repo_router.route("pkg:cocoapods/.*")
def build_cocoapods_repo_url(purl):
    """
    Return a CocoaPods repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)
    name = purl_data.name
    return name and f"https://cocoapods.org/pods/{name}"


@repo_router.route("pkg:maven/.*")
def build_maven_repo_url(purl):
    """
    Return a Maven repo URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)
    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version
    qualifiers = purl_data.qualifiers

    base_url = qualifiers.get("repository_url", DEFAULT_MAVEN_REPOSITORY)

    if namespace and name and version:
        namespace = namespace.replace(".", "/")
        return f"{base_url}/{namespace}/{name}/{version}"


# Download URLs:


@download_router.route("pkg:cargo/.*")
def build_cargo_download_url(purl):
    """
    Return a cargo download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://crates.io/api/v1/crates/{name}/{version}/download"


@download_router.route("pkg:(gem|rubygems)/.*")
def build_rubygems_download_url(purl):
    """
    Return a rubygems download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://rubygems.org/downloads/{name}-{version}.gem"


@download_router.route("pkg:npm/.*")
def build_npm_download_url(purl):
    """
    Return a npm download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version

    base_url = "https://registry.npmjs.org"

    if namespace:
        base_url += f"/{namespace}"

    if name and version:
        return f"{base_url}/{name}/-/{name}-{version}.tgz"


@download_router.route("pkg:maven/.*")
def build_maven_download_url(purl):
    """
    Return a maven download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version
    qualifiers = purl_data.qualifiers

    base_url = qualifiers.get("repository_url", DEFAULT_MAVEN_REPOSITORY)
    maven_type = qualifiers.get("type", "jar")  # default to "jar"
    classifier = qualifiers.get("classifier")

    if namespace and name and version:
        namespace = namespace.replace(".", "/")
        classifier = f"-{classifier}" if classifier else ""
        return f"{base_url}/{namespace}/{name}/{version}/{name}-{version}{classifier}.{maven_type}"


@download_router.route("pkg:hackage/.*")
def build_hackage_download_url(purl):
    """
    Return a hackage download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://hackage.haskell.org/package/{name}-{version}/{name}-{version}.tar.gz"


@download_router.route("pkg:nuget/.*")
def build_nuget_download_url(purl):
    """
    Return a nuget download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://www.nuget.org/api/v2/package/{name}/{version}"


@download_router.route("pkg:gitlab/.*", "pkg:bitbucket/.*", "pkg:github/.*")
def build_repo_download_url(purl):
    """
    Return a gitlab download URL from the `purl` string.
    """
    return get_repo_download_url(purl)


@download_router.route("pkg:hex/.*")
def build_hex_download_url(purl):
    """
    Return a hex download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://repo.hex.pm/tarballs/{name}-{version}.tar"


@download_router.route("pkg:golang/.*")
def build_golang_download_url(purl):
    """
    Return a golang download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    name = purl_data.name
    version = purl_data.version

    if not name:
        return

    # TODO: https://github.com/package-url/packageurl-python/issues/197
    if namespace:
        name = f"{namespace}/{name}"

    ename = escape_golang_path(name)
    eversion = escape_golang_path(version)

    if not eversion.startswith("v"):
        eversion = "v" + eversion

    if name and version:
        return f"https://proxy.golang.org/{ename}/@v/{eversion}.zip"


@download_router.route("pkg:pub/.*")
def build_pub_download_url(purl):
    """
    Return a pub download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"https://pub.dev/api/archives/{name}-{version}.tar.gz"


@download_router.route("pkg:swift/.*")
def build_swift_download_url(purl):
    """
    Return a Swift Package download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    name = purl_data.name
    version = purl_data.version
    namespace = purl_data.namespace

    if not (namespace or name or version):
        return

    return f"https://{namespace}/{name}/archive/{version}.zip"


@download_router.route("pkg:luarocks/.*")
def build_luarocks_download_url(purl):
    """
    Return a LuaRocks download URL from the `purl` string.
    """
    purl_data = PackageURL.from_string(purl)

    qualifiers = purl_data.qualifiers or {}

    repository_url = qualifiers.get("repository_url", "https://luarocks.org")

    name = purl_data.name
    version = purl_data.version

    if name and version:
        return f"{repository_url}/{name}-{version}.src.rock"


@download_router.route("pkg:conda/.*")
def build_conda_download_url(purl):
    """
    Resolve a Conda PURL to a real downloadable URL

    Supported qualifiers:
      - channel: e.g., main, conda-forge (required for deterministic base)
      - subdir: e.g., linux-64, osx-arm64, win-64, noarch
      - build:  exact build string (optional but recommended)
      - type:   'conda' or 'tar.bz2' (preference; fallback to whichever exists)
    """
    p = PackageURL.from_string(purl)
    if not p.name or not p.version:
        return None

    q = p.qualifiers or {}
    name = p.name
    version = p.version
    build = q.get("build")
    channel = q.get("channel") or "main"
    subdir = q.get("subdir") or "noarch"
    req_type = q.get("type")

    def _conda_base_for_channel(channel: str) -> str:
        """
        Map a conda channel to its base URL.
        - 'main' / 'defaults' -> repo.anaconda.com
        - any other channel    -> conda.anaconda.org/<channel>
        """
        ch = (channel or "").lower()
        if ch in ("main", "defaults"):
            return "https://repo.anaconda.com/pkgs/main"
        return f"https://conda.anaconda.org/{ch}"

    base = _conda_base_for_channel(channel)

    package_identifier = (
        f"{name}-{version}-{build}.{req_type}" if build else f"{name}-{version}.{req_type}"
    )

    download_url = f"{base}/{subdir}/{package_identifier}"
    return download_url


@download_router.route("pkg:alpm/.*")
def build_alpm_download_url(purl_str):
    purl = PackageURL.from_string(purl_str)
    name = purl.name
    version = purl.version
    arch = purl.qualifiers.get("arch", "any")

    if not name or not version:
        return None

    first_letter = name[0]
    url = f"https://archive.archlinux.org/packages/{first_letter}/{name}/{name}-{version}-{arch}.pkg.tar.zst"
    return url


def normalize_version(version: str) -> str:
    """
    Remove the epoch (if any) from a Debian version.
    E.g., "1:2.4.47-2" becomes "2.4.47-2"
    """
    if ":" in version:
        _, v = version.split(":", 1)
        return v
    return version


@download_router.route("pkg:deb/.*")
def build_deb_download_url(purl_str: str) -> str:
    """
    Construct a download URL for a Debian or Ubuntu package PURL.
    Supports optional 'repository_url' in qualifiers.
    """
    p = PackageURL.from_string(purl_str)

    name = p.name
    version = p.version
    namespace = p.namespace
    qualifiers = p.qualifiers or {}
    arch = qualifiers.get("arch")
    repository_url = qualifiers.get("repository_url")

    if not name or not version:
        raise ValueError("Both name and version must be present in deb purl")

    if not arch:
        arch = "source"

    if repository_url:
        base_url = repository_url.rstrip("/")
    else:
        if namespace == "debian":
            base_url = "https://deb.debian.org/debian"
        elif namespace == "ubuntu":
            base_url = "http://archive.ubuntu.com/ubuntu"
        else:
            raise NotImplementedError(f"Unsupported distro namespace: {namespace}")

    norm_version = normalize_version(version)

    if arch == "source":
        filename = f"{name}_{norm_version}.dsc"
    else:
        filename = f"{name}_{norm_version}_{arch}.deb"

    pool_path = f"/pool/main/{name[0].lower()}/{name}"

    return f"{base_url}{pool_path}/{filename}"


@download_router.route("pkg:apk/.*")
def build_apk_download_url(purl):
    """
    Return a download URL for a fully qualified Alpine Linux package PURL.

    Example:
    pkg:apk/acct@6.6.4-r0?arch=x86&alpine_version=v3.11&repo=main
    """
    purl = PackageURL.from_string(purl)
    name = purl.name
    version = purl.version
    arch = purl.qualifiers.get("arch")
    repo = purl.qualifiers.get("repo")
    alpine_version = purl.qualifiers.get("alpine_version")

    if not name or not version or not arch or not repo or not alpine_version:
        raise ValueError(
            "All qualifiers (arch, repo, alpine_version) and name/version must be present in apk purl"
        )

    return (
        f"https://dl-cdn.alpinelinux.org/alpine/{alpine_version}/{repo}/{arch}/{name}-{version}.apk"
    )


def get_repo_download_url(purl):
    """
    Return ``download_url`` if present in ``purl`` qualifiers or
    if ``namespace``, ``name`` and ``version`` are present in ``purl``
    else return None.
    """
    purl_data = PackageURL.from_string(purl)

    namespace = purl_data.namespace
    type = purl_data.type
    name = purl_data.name
    version = purl_data.version
    qualifiers = purl_data.qualifiers

    download_url = qualifiers.get("download_url")
    if download_url:
        return download_url

    if not (namespace and name and version):
        return

    version_prefix = qualifiers.get("version_prefix", "")
    version = f"{version_prefix}{version}"

    return get_repo_download_url_by_package_type(
        type=type, namespace=namespace, name=name, version=version
    )


# TODO: https://github.com/package-url/packageurl-python/issues/196
def escape_golang_path(path: str) -> str:
    """
    Return an case-encoded module path or version name.

    This is done by replacing every uppercase letter with an exclamation mark followed by the
    corresponding lower-case letter, in order to avoid ambiguity when serving from case-insensitive
    file systems.

    See https://golang.org/ref/mod#goproxy-protocol.
    """
    escaped_path = ""
    for c in path:
        if c >= "A" and c <= "Z":
            # replace uppercase with !lowercase
            escaped_path += "!" + chr(ord(c) + ord("a") - ord("A"))
        else:
            escaped_path += c
    return escaped_path
