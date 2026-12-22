"""Check an SBOM against OSV.dev without storing anything, for a CI build.

Vulnerabilities the team has already dismissed on the same package and version
(accepted risk, false positive) are left out. One marked as fixed is not: a
build that still ships that version is not fixed.
"""

import asyncio
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from uuid import UUID

from cvewatcher.apps.inventory.models import AssetCve
from cvewatcher.schemas import FindingStatus
from cvewatcher.services import matching
from cvewatcher.services.osv import OsvClient, osv_client
from cvewatcher.services.sbom import Package
from cvewatcher.services.severity import band_rank, severity_band

# Vulnerable packages whose details are fetched at once.
_CONCURRENCY = 8

_DISMISSED = (FindingStatus.ACCEPTED_RISK.value, FindingStatus.FALSE_POSITIVE.value)


class FailOn(StrEnum):
    """The lowest severity that fails the check."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class SbomCheck:
    checked: int = 0
    # Without a version OSV.dev lists every vulnerability the package ever had.
    unversioned: list[str] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    dismissed: int = 0

    @property
    def passed(self) -> bool:
        return not any(v["blocking"] for v in self.vulnerabilities)

    @property
    def by_severity(self) -> dict[str, int]:
        return dict(Counter(v["severity"] for v in self.vulnerabilities))


def _blocks(cve_id: str, severity: str, fail_on: FailOn) -> bool:
    # A malicious package (MAL-…) has no CVSS score, and no acceptable severity.
    return cve_id.startswith("MAL-") or band_rank(severity) >= band_rank(fail_on)


async def check_packages(
    team_id: UUID,
    packages: Iterable[Package],
    fail_on: FailOn,
    client: OsvClient = osv_client,
) -> SbomCheck:
    """Look every package up; raises ``OsvError`` if any lookup got no answer."""
    result = SbomCheck()
    versioned: list[tuple[str, str, str]] = []
    for package in packages:
        if package.version:
            versioned.append((package.ecosystem, package.name, package.version))
        else:
            result.unversioned.append(package.name)
    result.checked = len(versioned)

    affected = await client.affected(versioned)
    semaphore = asyncio.Semaphore(_CONCURRENCY)

    async def details(key: tuple[str, str, str]) -> list[dict[str, Any]]:
        async with semaphore:
            return matching.merge_duplicates(await client.search(*key))

    found = await asyncio.gather(*map(details, affected))
    dismissed = await _dismissed(team_id) if any(found) else set()

    for key, findings in zip(affected, found, strict=True):
        ecosystem, name, version = key
        for finding in findings:
            cve_id = finding["cve_id"]
            if (*key, cve_id) in dismissed:
                result.dismissed += 1
                continue
            severity = severity_band(finding["severity"])
            result.vulnerabilities.append(
                {
                    "package": name,
                    "version": version,
                    "ecosystem": ecosystem,
                    "cve_id": cve_id,
                    "severity": severity,
                    "score": finding["score"],
                    "summary": finding["summary"],
                    "fixed_versions": finding["fixed_versions"],
                    "cve_url": finding["cve_url"],
                    "blocking": _blocks(cve_id, severity, fail_on),
                }
            )
    result.vulnerabilities.sort(
        key=lambda v: (
            not v["blocking"],
            -band_rank(v["severity"]),
            -(v["score"] or 0.0),
            v["package"],
            v["cve_id"],
        )
    )
    return result


async def _dismissed(team_id: UUID) -> set[tuple[str | None, str, str | None, str]]:
    """(ecosystem, name, version, CVE id) of what the team decided to ignore."""
    links = await AssetCve.filter(
        asset__team_id=team_id, status__in=_DISMISSED
    ).select_related("asset")
    return {
        (link.asset.ecosystem, link.asset.name, link.asset.version, link.cve_id)
        for link in links
    }
