-- hinoki migration 0006-asset-teams (PostgreSQL)
-- generated from the models; reviewed: each asset goes to the personal team of
-- the account that owned it by email. SQLite rebuilds the table instead.

-- Assets of an account that no longer exists: nobody can open them, and they
-- have no team to go to. Their findings first: SQLite does not cascade while it
-- migrates.
DELETE FROM "asset_cves" WHERE "asset_id" IN (
    SELECT "id" FROM "assets" WHERE "user_email" NOT IN (SELECT "email" FROM "users")
);
DELETE FROM "assets" WHERE "user_email" NOT IN (SELECT "email" FROM "users");

-- add assets.team_id
ALTER TABLE "assets" ADD COLUMN "team_id" uuid REFERENCES "teams" ("id") ON DELETE CASCADE;
UPDATE "assets" SET "team_id" = (SELECT u."id" FROM "users" u WHERE u."email" = "assets"."user_email");
ALTER TABLE "assets" ALTER COLUMN "team_id" SET NOT NULL;

-- index assets (team_id)
CREATE INDEX "ix_assets_team_id_787c8be3" ON "assets" ("team_id");
