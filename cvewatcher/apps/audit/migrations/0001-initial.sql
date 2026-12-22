-- hinoki migration 0001-initial
-- generated from the models; review it.

-- create table audit_events
CREATE TABLE "audit_events" (
    "id" uuid PRIMARY KEY,
    "occurred_at" timestamptz NOT NULL,
    "user_email" varchar(100) NOT NULL,
    "actor" varchar(10) NOT NULL,
    "action" varchar(40) NOT NULL,
    "asset_id" uuid,
    "asset_name" varchar(160),
    "cve_id" varchar(64),
    "ip" varchar(64),
    "details" jsonb
);
CREATE INDEX "ix_audit_events_user_email_occurred_at_cb95ca18" ON "audit_events" ("user_email", "occurred_at");
CREATE INDEX "ix_audit_events_asset_id_cve_id_f910a877" ON "audit_events" ("asset_id", "cve_id");
CREATE INDEX "ix_audit_events_occurred_at_b37dba26" ON "audit_events" ("occurred_at");
