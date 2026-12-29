"""Inventory: the users' assets, the shared CVE records and the findings that
link them. Persistence only; nothing here knows about HTTP.

Assets belong to a team (``team_id``). ``user_email`` is who added them, as text:
it gives no access.
"""

from datetime import datetime
from typing import ClassVar
from uuid import UUID, uuid4

from hinoki import db
from hinoki.orm import Model, OnDelete, Related, field, foreign_key, pk
from hinoki.schema import JsonValue
from hinoki.utils import utc_now

from cvewatcher.apps.accounts.models import Team, lowercase_email
from cvewatcher.services.severity import band_rank


@db.table("assets")
@db.indexed("team_id")
@db.indexed("user_email")
class Asset(Model):
    id: UUID = pk(default_factory=uuid4)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE)
    name: str = field(max_length=100)
    version: str | None = field(max_length=50, default=None)
    cpe: str | None = field(max_length=255, default=None)
    ecosystem: str | None = field(max_length=50, default=None)
    user_email: str = field(max_length=100, validators=(lowercase_email,))
    description: str | None = None
    created_at: datetime | None = field(default_factory=utc_now)
    # Last scan in which every source answered; findings not seen then are gone.
    last_scanned_at: datetime | None = None
    # Sort key, kept by before_save: the name lowercased, so lists sort by name
    # whatever its case, the same on every database.
    sort_name: str = field(max_length=100, default="")
    # Set when no project uses it any more: no longer scanned nor listed, but its
    # findings and history stay (services.projects).
    archived_at: datetime | None = None
    # Tracked whatever the projects use; False if only a project brought it in.
    standalone: bool = True

    def before_save(self) -> None:
        self.sort_name = self.name.lower()


@db.table("projects")
@db.unique("team_id", "sort_name")
class Project(Model):
    """A product of the team, and the packages its last SBOM listed."""

    id: UUID = pk(default_factory=uuid4)
    team_id: UUID = foreign_key(Team, on_delete=OnDelete.CASCADE)
    name: str = field(max_length=100)
    # The name lowercased, kept by before_save: "Portal" and "portal" are one.
    sort_name: str = field(max_length=100, default="")
    created_at: datetime = field(default_factory=utc_now)
    last_import_at: datetime | None = None

    def before_save(self) -> None:
        self.sort_name = self.name.lower()


@db.table("project_assets")
@db.unique("project_id", "asset_id")
@db.indexed("asset_id")
class ProjectAsset(Model):
    """A package a project uses; several projects may use the same one."""

    project: ClassVar[Related[Project]]
    asset: ClassVar[Related[Asset]]

    id: UUID = pk(default_factory=uuid4)
    project_id: UUID = foreign_key(Project, on_delete=OnDelete.CASCADE)
    asset_id: UUID = foreign_key(Asset, on_delete=OnDelete.CASCADE)
    added_at: datetime | None = field(default_factory=utc_now)


@db.table("project_past_assets")
@db.indexed("project_id")
@db.indexed("asset_id")
class ProjectPastAsset(Model):
    """A package a project used and no longer does: once per time it left.

    How long the project was exposed to its vulnerabilities depends on it.
    """

    id: UUID = pk(default_factory=uuid4)
    project_id: UUID = foreign_key(Project, on_delete=OnDelete.CASCADE)
    asset_id: UUID = foreign_key(Asset, on_delete=OnDelete.CASCADE)
    added_at: datetime | None = None
    removed_at: datetime = field(default_factory=utc_now)


@db.table("cves")
@db.indexed("publish_date")
class Cve(Model, label="CVE", plural="CVEs"):
    """Global metadata of a vulnerability (CVE or OSV id); never tenant data."""

    id: str = pk(max_length=64)
    summary: str | None = None
    severity: str | None = field(max_length=20, default=None)
    score: float | None = None
    publish_date: datetime | None = None
    modified_date: datetime | None = field(default_factory=utc_now)
    affected_products: JsonValue | None = None
    kev: bool | None = None
    epss: float | None = None

    # Sort keys, kept by before_save. SQLite and PostgreSQL place NULLs at
    # opposite ends of an ordering, so the findings list sorts by these
    # non-null copies: a missing score, EPSS or date sorts last when
    # descending, an unknown KEV status as "not in KEV".
    severity_rank: int = 0  # band_rank: 0 unknown, 1 LOW .. 4 CRITICAL
    in_kev: bool = False
    score_rank: float = -1.0
    epss_rank: float = -1.0
    has_publish_date: bool = False

    def before_save(self) -> None:
        self.severity_rank = band_rank(self.severity)
        self.in_kev = self.kev is True
        self.score_rank = self.score if self.score is not None else -1.0
        self.epss_rank = self.epss if self.epss is not None else -1.0
        self.has_publish_date = self.publish_date is not None


@db.table("service_checks")
class ServiceCheck(Model):
    """When a service last worked, and last failed (services.status)."""

    name: str = pk(max_length=20)
    ok_at: datetime | None = None
    failed_at: datetime | None = None
    # The outage going on, as services.watch sees it, and when the admins were told.
    down_since: datetime | None = None
    alerted_at: datetime | None = None


@db.table("asset_cves")
@db.unique("asset_id", "cve_id")
@db.indexed("cve_id")
class AssetCve(Model, label="Finding", plural="Findings"):
    """A CVE that affects an asset: the per-user finding and its triage state."""

    # The loaded relations (``select_related("asset", "cve")``), typed.
    asset: ClassVar[Related[Asset]]
    cve: ClassVar[Related[Cve]]

    # 2.x keyed this table by (asset_id, cve_id); Hinoki models have one key.
    id: UUID = pk(default_factory=uuid4)
    asset_id: UUID = foreign_key(Asset, on_delete=OnDelete.CASCADE)
    cve_id: str = foreign_key(Cve, on_delete=OnDelete.CASCADE)
    first_seen: datetime | None = field(default_factory=utc_now)
    # Triage state: open | acknowledged | fixed | false_positive | accepted_risk.
    status: str = field(max_length=20, default="open")
    notes: str | None = None
    updated_at: datetime | None = field(default_factory=utc_now)
    # Last KEV/severity seen by monitoring, to detect escalations; NULL until
    # first observed, so existing findings get a silent baseline.
    kev: bool | None = None
    severity: str | None = field(max_length=20, default=None)
    last_seen: datetime | None = None
    relevance_reason: str | None = None
    # Versions that fix it, nearest upgrade first: a list of strings, NULL when
    # none is known. Here, not on the CVE: it depends on the package and version.
    fixed_versions: JsonValue | None = None
    # When a complete scan, or a change of the asset's name or version, stopped
    # finding it; NULL while it is current. Cleared if it comes back, while
    # first_seen stays: first_seen to resolved_at is how long it was exposed.
    resolved_at: datetime | None = None
