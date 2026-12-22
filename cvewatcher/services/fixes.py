"""Which versions fix a vulnerability, for the version an asset runs.

Pure functions over what OSV.dev and NVD publish. An advisory often covers
several packages and release branches, each with its own fix: only those of the
asset's own package count, and only the ones newer than what it runs.
"""

import re
from collections.abc import Iterable
from typing import Any

from packaging.version import InvalidVersion, Version

# Third-party text, stored with each finding: keep it bounded.
_MAX_LENGTH = 64
_MAX_VERSIONS = 10


def osv_fixes(
    vuln: dict[str, Any], ecosystem: str, name: str, installed: str | None
) -> list[str]:
    """The fixed versions an OSV record gives for this package."""
    return upgrades(
        (
            event["fixed"]
            for affected in vuln.get("affected") or []
            if _same_package(affected.get("package") or {}, ecosystem, name)
            for version_range in affected.get("ranges") or []
            # A GIT range names commits, not versions.
            if version_range.get("type") != "GIT"
            for event in version_range.get("events") or []
            if event.get("fixed")
        ),
        installed,
    )


def nvd_fixes(products: Iterable[dict[str, Any]], installed: str | None) -> list[str]:
    """The first versions NVD excludes from the vulnerable ranges of ``products``.

    ``products`` are the CVE's entries that identify the asset. A range that
    ends *including* a version does not say which one fixes it.
    """
    return upgrades(
        (p["version_end"] for p in products if p.get("version_end")), installed
    )


def upgrades(versions: Iterable[Any], installed: str | None) -> list[str]:
    """``versions`` without repeats, nearest upgrade first.

    Those not newer than ``installed`` are fixes of older branches: left out.
    A version that cannot be compared is kept, after the others.
    """
    current = _parse(installed)
    comparable: dict[str, Version] = {}
    others: list[str] = []
    for value in versions:
        text = str(value).strip()
        if not text or text == "0" or len(text) > _MAX_LENGTH:
            continue
        parsed = _parse(text)
        if parsed is None:
            if text not in others:
                others.append(text)
        elif current is None or parsed > current:
            comparable[text] = parsed
    ordered = sorted(comparable, key=lambda text: comparable[text])
    return [*ordered, *others][:_MAX_VERSIONS]


def _parse(value: str | None) -> Version | None:
    try:
        return Version(value) if value else None
    except InvalidVersion:
        return None


def _same_package(package: dict[str, Any], ecosystem: str, name: str) -> bool:
    theirs = str(package.get("ecosystem") or "")
    # "Debian:12" is that release only; plain "Debian" is any release.
    if ":" not in ecosystem:
        theirs = theirs.partition(":")[0]
    if theirs.lower() != ecosystem.lower():
        return False
    return _canonical(theirs, str(package.get("name") or "")) == _canonical(
        ecosystem, name
    )


def _canonical(ecosystem: str, name: str) -> str:
    name = name.strip().lower()
    # PyPI alone treats these separators as equal (PEP 503): on npm,
    # "lodash.pick" and "lodash-pick" are two packages.
    if ecosystem.lower() == "pypi":
        return re.sub(r"[-_.]+", "-", name)
    return name
