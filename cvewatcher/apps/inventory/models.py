"""Inventory: the users' assets, the shared CVE records and the findings that
link them. Persistence only; nothing here knows about HTTP.

Assets belong to a user by email (``user_email``), not by a foreign key, as in
CVE Watcher 2.x: tokens carry the email and ownership is that exact string.
"""

from datetime import datetime
from typing import ClassVar
from uuid import UUID, uuid4

from hinoki import db
from hinoki.orm import Model, OnDelete, Related, field, foreign_key, pk
from hinoki.schema import JsonValue
from hinoki.utils import utc_now

from cvewatcher.apps.accounts.models import lowercase_email


@db.table("assets")
@db.indexed("user_email")
class Asset(Model):
    id: UUID = pk(default_factory=uuid4)
    name: str = field(max_length=100)
    version: str | None = field(max_length=50, default=None)
    cpe: str | None = field(max_length=255, default=None)
    ecosystem: str | None = field(max_length=50, default=None)
    user_email: str = field(max_length=100, validators=(lowercase_email,))
    description: str | None = None
    created_at: datetime | None = field(default_factory=utc_now)
    # Last scan in which every source answered; findings not seen then are gone.
    last_scanned_at: datetime | None = None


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
    # When a complete scan, or a change of the asset's name or version, stopped
    # finding it; NULL while it is current. Cleared if it comes back, while
    # first_seen stays: first_seen to resolved_at is how long it was exposed.
    resolved_at: datetime | None = None
