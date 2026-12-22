"""What a request may do, and what each role of a team gives."""

from enum import StrEnum

from hinoki import auth


class Permission(auth.Permission):
    # The whole instance (services.admins), not a team.
    ADMIN = "admin"

    READ = "findings:read"  # assets, findings and their history
    CHECK = "sbom:check"
    TRIAGE = "findings:triage"
    ASSETS = "assets:write"
    SCAN = "scan:run"
    MEMBERS = "team:members"  # members, invitations and the team's name
    DELETE_TEAM = "team:delete"


class TokenPermission(StrEnum):
    """What an API token may be given: a team's data, never its members."""

    CHECK = Permission.CHECK.value
    READ = Permission.READ.value
    TRIAGE = Permission.TRIAGE.value
    ASSETS = Permission.ASSETS.value
    SCAN = Permission.SCAN.value


class Role(StrEnum):
    """What a member may do; each role includes the ones after it."""

    OWNER = "owner"  # everything, deleting the team included
    ADMIN = "admin"  # members, invitations and settings
    EDITOR = "editor"  # assets, scans and triage
    VIEWER = "viewer"  # reads only

    @property
    def permissions(self) -> frozenset[Permission]:
        return _GIVEN[self]

    def may_manage(self, role: "Role") -> bool:
        """Whether it may give this role, or take it away. Only owners make owners."""
        return self is Role.OWNER or (self is Role.ADMIN and role is not Role.OWNER)


READ_ONLY = frozenset({Permission.READ, Permission.CHECK})
READ_WRITE = READ_ONLY | {Permission.TRIAGE, Permission.ASSETS, Permission.SCAN}

_GIVEN = {
    Role.VIEWER: READ_ONLY,
    Role.EDITOR: READ_WRITE,
    Role.ADMIN: READ_WRITE | {Permission.MEMBERS},
    Role.OWNER: READ_WRITE | {Permission.MEMBERS, Permission.DELETE_TEAM},
}
