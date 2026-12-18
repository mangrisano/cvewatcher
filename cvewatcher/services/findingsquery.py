"""Read side of findings: the user's current findings, straight from the database.

Scans write ``asset_cves`` and ``cves``; this module pages, filters, sorts and
counts them in SQL, so reading never waits on NVD or OSV.dev. The statements
are raw SQL (the ORM has no joins across three tables with computed ordering),
written with ``?`` and numbered for PostgreSQL by ``numbered_placeholders``.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, get_args
from uuid import UUID

from hinoki.db import numbered_placeholders
from hinoki.orm import current_database

from cvewatcher.schemas import SUPPRESSED_STATUSES, FindingStatus
from cvewatcher.services.findingsrepo import VISIBLE_LINK_SQL
from cvewatcher.services.severity import KNOWN_SEVERITIES, band_rank, severity_band

SortKey = Literal["cve_id", "asset_name", "severity", "score", "kev", "epss", "status"]
SORT_KEYS = get_args(SortKey)

_KNOWN = sorted(KNOWN_SEVERITIES)
_OPEN = FindingStatus.OPEN.value
# Literals only (no placeholders) so the same text can sit in SELECT and ORDER BY.
_STATUS = f"COALESCE(l.status, '{_OPEN}')"
_SEVERITY_RANK = (
    "CASE "
    + " ".join(
        f"WHEN UPPER(c.severity) = '{name}' THEN {band_rank(name)}" for name in _KNOWN
    )
    + " ELSE 0 END"
)
_IN_KEV = "CASE WHEN c.kev THEN 1 ELSE 0 END"
_SORT_COLUMNS = {
    "cve_id": "l.cve_id",
    "asset_name": "LOWER(a.name)",
    "severity": _SEVERITY_RANK,
    "score": "COALESCE(c.score, -1)",
    "kev": _IN_KEV,
    "epss": "COALESCE(c.epss, -1)",
    "status": _STATUS,
}
_FROM = (
    " FROM asset_cves l"
    " JOIN cves c ON c.id = l.cve_id"
    " JOIN assets a ON a.id = l.asset_id"
)


@dataclass(frozen=True)
class FindingFilters:
    days: int = 0
    include_suppressed: bool = False
    severity: str | None = None
    status: str | None = None
    search: str | None = None
    sort: str | None = None
    descending: bool = True
    asset_id: Any | None = None


@dataclass
class FindingsPage:
    # Counts cover every active finding; ``matched`` also applies the filters.
    total: int = 0
    kev: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)
    by_status: dict[str, int] = field(default_factory=dict)
    matched: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)


_NO_FILTERS = FindingFilters()


def advisory_url(finding_id: str) -> str:
    if finding_id.startswith("CVE-"):
        return f"https://www.cve.org/CVERecord?id={finding_id}"
    return f"https://osv.dev/vulnerability/{finding_id}"


class _Where:
    """A growing WHERE clause and its parameters, in order."""

    def __init__(self) -> None:
        self.terms: list[str] = []
        self.params: list[Any] = []

    def add(self, term: str, *params: Any) -> None:
        self.terms.append(term)
        self.params.extend(params)

    def copy(self) -> "_Where":
        other = _Where()
        other.terms = list(self.terms)
        other.params = list(self.params)
        return other

    @property
    def sql(self) -> str:
        return " WHERE " + " AND ".join(self.terms)


async def _fetch(sql: str, params: list[Any]) -> list[dict[str, Any]]:
    database = current_database()
    return await database.afetch(numbered_placeholders(database.dialect, sql), *params)


async def _count(where: _Where, extra: str = "") -> int:
    rows = await _fetch(f"SELECT COUNT(*) AS n{_FROM}{where.sql}{extra}", where.params)
    return int(rows[0]["n"])


async def query_findings(
    user_email: str,
    filters: FindingFilters = _NO_FILTERS,
    limit: int | None = None,
    offset: int = 0,
) -> FindingsPage:
    """The user's current findings: counts plus one sorted page (all if no limit)."""
    active = _active(user_email, filters)
    page = FindingsPage(
        total=await _count(active),
        kev=await _count(active, " AND c.kev"),
    )
    for row in await _fetch(
        f"SELECT c.severity AS severity, COUNT(*) AS n{_FROM}{active.sql} GROUP BY c.severity",
        active.params,
    ):
        band = severity_band(row["severity"])
        page.by_severity[band] = page.by_severity.get(band, 0) + int(row["n"])
    for row in await _fetch(
        f"SELECT l.status AS status, COUNT(*) AS n{_FROM}{active.sql} GROUP BY l.status",
        active.params,
    ):
        name = row["status"] or _OPEN
        page.by_status[name] = page.by_status.get(name, 0) + int(row["n"])

    matching = _filtered(active, filters)
    page.matched = await _count(matching)
    if limit == 0:
        return page
    sql = (
        "SELECT l.cve_id AS cve_id, l.status AS status, l.notes AS notes,"
        " l.relevance_reason AS relevance_reason,"
        " a.id AS asset_id, a.name AS asset_name, a.version AS asset_version,"
        " a.ecosystem AS asset_ecosystem,"
        " c.severity AS severity, c.score AS score, c.summary AS summary,"
        " c.publish_date AS publish_date, c.modified_date AS modified_date,"
        " c.kev AS kev, c.epss AS epss"
        f"{_FROM}{matching.sql} ORDER BY {_ordering(filters)}"
    )
    params = list(matching.params)
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params += [limit, offset]
    elif offset:
        # SQLite needs a LIMIT before OFFSET; -1 means none there, and
        # PostgreSQL takes LIMIT ALL.
        sql += (
            " LIMIT ALL OFFSET ?"
            if current_database().dialect == "postgres"
            else (" LIMIT -1 OFFSET ?")
        )
        params.append(offset)
    page.findings = [_as_finding(row) for row in await _fetch(sql, params)]
    return page


async def exposure_by_asset(user_email: str) -> dict[UUID, dict[str, Any]]:
    """Per asset with active findings: how many, how many in KEV, the worst band."""
    active = _active(user_email, _NO_FILTERS)
    rows = await _fetch(
        "SELECT l.asset_id AS asset_id, c.severity AS severity, c.kev AS kev,"
        f" COUNT(*) AS n{_FROM}{active.sql}"
        " GROUP BY l.asset_id, c.severity, c.kev",
        active.params,
    )
    exposure: dict[UUID, dict[str, Any]] = {}
    for row in rows:
        entry = exposure.setdefault(
            _uuid(row["asset_id"]), {"total": 0, "kev": 0, "worst": "UNKNOWN"}
        )
        count = int(row["n"])
        entry["total"] += count
        if row["kev"]:
            entry["kev"] += count
        band = severity_band(row["severity"])
        if band_rank(band) > band_rank(entry["worst"]):
            entry["worst"] = band
    return exposure


async def scan_state(user_email: str) -> tuple[datetime | None, int, int]:
    """Last full scan of the user's assets, how many never had one, and the total."""
    rows = await _fetch(
        "SELECT MAX(last_scanned_at) AS last_scan,"
        " SUM(CASE WHEN last_scanned_at IS NULL THEN 1 ELSE 0 END) AS unscanned,"
        " COUNT(id) AS total FROM assets WHERE user_email = ?",
        [user_email],
    )
    row = rows[0]
    return (
        _datetime(row["last_scan"]),
        int(row["unscanned"] or 0),
        int(row["total"] or 0),
    )


def _active(user_email: str, filters: FindingFilters) -> _Where:
    where = _Where()
    where.add("a.user_email = ?", user_email)
    where.add(VISIBLE_LINK_SQL)
    if not filters.include_suppressed:
        marks = ", ".join("?" for _ in SUPPRESSED_STATUSES)
        where.add(f"{_STATUS} NOT IN ({marks})", *sorted(SUPPRESSED_STATUSES))
    if filters.asset_id is not None:
        where.add("l.asset_id = ?", UUID(str(filters.asset_id)))
    if filters.days > 0:
        where.add(
            "c.publish_date >= ?", datetime.now(UTC) - timedelta(days=filters.days)
        )
    return where


def _filtered(active: _Where, filters: FindingFilters) -> _Where:
    where = active.copy()
    if filters.severity == "UNKNOWN":
        marks = ", ".join("?" for _ in _KNOWN)
        where.add(
            f"(c.severity IS NULL OR UPPER(c.severity) NOT IN ({marks}))", *_KNOWN
        )
    elif filters.severity:
        where.add("UPPER(c.severity) = ?", filters.severity)
    if filters.status:
        where.add(f"{_STATUS} = ?", filters.status)
    if filters.search:
        escaped = (
            filters.search.lower()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        where.add(
            "(LOWER(l.cve_id) LIKE ? ESCAPE '\\'"
            " OR LOWER(a.name) LIKE ? ESCAPE '\\'"
            " OR LOWER(a.ecosystem) LIKE ? ESCAPE '\\')",
            pattern,
            pattern,
            pattern,
        )
    return where


def _ordering(filters: FindingFilters) -> str:
    # KEV first, then severity, exploit probability and recency.
    default = [
        f"{_IN_KEV} DESC",
        f"{_SEVERITY_RANK} DESC",
        "COALESCE(c.epss, -1) DESC",
        "CASE WHEN c.publish_date IS NULL THEN 1 ELSE 0 END",
        "c.publish_date DESC",
    ]
    # Unique tie-break so pages never repeat or skip rows.
    tie_break = ["l.asset_id", "l.cve_id"]
    column = _SORT_COLUMNS.get(filters.sort or "")
    if column is None:
        return ", ".join(default + tie_break)
    chosen = f"{column} {'DESC' if filters.descending else 'ASC'}"
    return ", ".join([chosen, *default, *tie_break])


def _as_finding(row: dict[str, Any]) -> dict[str, Any]:
    cve_id = str(row["cve_id"])
    return {
        "cve_id": cve_id,
        "asset_id": _uuid(row["asset_id"]),
        "asset_name": row["asset_name"],
        "asset_version": row["asset_version"],
        "asset_ecosystem": row["asset_ecosystem"],
        "severity": row["severity"],
        "score": row["score"],
        "summary": row["summary"],
        "publish_date": _iso(row["publish_date"]),
        "modified_date": _iso(row["modified_date"]),
        "cve_url": advisory_url(cve_id),
        "relevance_reason": row["relevance_reason"],
        "kev": bool(row["kev"]),
        "epss": row["epss"],
        "status": row["status"] or _OPEN,
        "notes": row["notes"],
    }


def _uuid(value: Any) -> UUID:
    if isinstance(value, UUID):
        return value
    if isinstance(value, bytes | bytearray) and len(value) == 16:
        return UUID(bytes=bytes(value))
    return UUID(str(value))


def _datetime(value: Any) -> datetime | None:
    """A raw timestamp as aware UTC: SQLite hands back text, PostgreSQL datetimes."""
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value


def _iso(value: Any) -> str | None:
    moment = _datetime(value)
    return moment.isoformat() if moment is not None else None
