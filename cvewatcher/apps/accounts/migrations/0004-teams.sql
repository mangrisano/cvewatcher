-- hinoki migration 0004-teams
-- generated from the models; reviewed: every account gets its personal team.

-- create table teams
CREATE TABLE "teams" (
    "id" uuid PRIMARY KEY,
    "name" varchar(100) NOT NULL,
    "personal" boolean NOT NULL,
    "created_at" timestamptz NOT NULL
);

-- create table memberships
CREATE TABLE "memberships" (
    "id" uuid PRIMARY KEY,
    "team_id" uuid NOT NULL REFERENCES "teams" ("id") ON DELETE CASCADE,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "role" varchar(10) NOT NULL,
    "created_at" timestamptz NOT NULL,
    UNIQUE ("team_id", "user_id")
);
CREATE INDEX "ix_memberships_user_id_80666598" ON "memberships" ("user_id");

-- Written by hand; both dialects. A personal team has its user's id, and so does
-- that user's membership of it (services.teams.create_user).
INSERT INTO "teams" ("id", "name", "personal", "created_at")
SELECT "id", 'Personal', TRUE, COALESCE("created_at", CURRENT_TIMESTAMP) FROM "users";

INSERT INTO "memberships" ("id", "team_id", "user_id", "role", "created_at")
SELECT "id", "id", "id", 'owner', COALESCE("created_at", CURRENT_TIMESTAMP) FROM "users";
