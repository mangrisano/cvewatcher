-- hinoki migration 0002-event-teams
-- generated from the models; reviewed: past events about assets get their team.

-- add audit_events.team_id
ALTER TABLE "audit_events" ADD COLUMN "team_id" uuid;

-- index audit_events (team_id, occurred_at)
CREATE INDEX "ix_audit_events_team_id_occurred_at_f609bc4e" ON "audit_events" ("team_id", "occurred_at");

-- Written by hand; both dialects.
UPDATE "audit_events" SET "team_id" = (
    SELECT u."id" FROM "users" u WHERE u."email" = "audit_events"."user_email"
)
WHERE "asset_id" IS NOT NULL;
