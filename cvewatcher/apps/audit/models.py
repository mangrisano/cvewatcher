"""The audit log: who did what, and when. Persistence only.

Events are written once and never updated. They leave the table only when they
are older than AUDIT_RETENTION_DAYS or when their account is deleted; those of
the teams it shared stay, without its email.
"""

from datetime import datetime
from uuid import UUID, uuid4

from hinoki import db
from hinoki.orm import Model, field, pk
from hinoki.schema import JsonValue
from hinoki.utils import utc_now


@db.table("audit_events")
@db.indexed("user_email", "occurred_at")
@db.indexed("team_id", "occurred_at")
@db.indexed("asset_id", "cve_id")
@db.indexed("occurred_at")
class AuditEvent(Model):
    id: UUID = pk(default_factory=uuid4)
    occurred_at: datetime = field(default_factory=utc_now)
    # The account that did it, by email; for a scan's events, who added the asset.
    user_email: str = field(max_length=100)
    # The team it happened in, whose members see it; None for what concerns the
    # account itself, which only that account sees.
    team_id: UUID | None = None
    # user: the account itself; system: a scan; anonymous: a failed sign-in.
    actor: str = field(max_length=10)
    action: str = field(max_length=40)
    # No foreign keys, and the asset's name as it was: the event outlives both.
    asset_id: UUID | None = None
    asset_name: str | None = field(max_length=160, default=None)
    cve_id: str | None = field(max_length=64, default=None)
    ip: str | None = field(max_length=64, default=None)
    details: JsonValue | None = None
