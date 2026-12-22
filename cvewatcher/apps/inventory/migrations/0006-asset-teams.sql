-- hinoki migration 0006-asset-teams
-- generated from the models (SQLite); reviewed: each asset goes to the personal
-- team of the account that owned it by email.

-- Assets of an account that no longer exists: nobody can open them, and they
-- have no team to go to. Their findings first: SQLite does not cascade while it
-- migrates.
DELETE FROM "asset_cves" WHERE "asset_id" IN (
    SELECT "id" FROM "assets" WHERE "user_email" NOT IN (SELECT "email" FROM "users")
);
DELETE FROM "assets" WHERE "user_email" NOT IN (SELECT "email" FROM "users");

-- rebuild table assets
CREATE TABLE "__hinoki_3685e330" (
    "id" UUID PRIMARY KEY,
    "team_id" UUID NOT NULL REFERENCES "teams" ("id") ON DELETE CASCADE,
    "name" varchar(100) NOT NULL,
    "version" varchar(50),
    "cpe" varchar(255),
    "ecosystem" varchar(50),
    "user_email" varchar(100) NOT NULL,
    "description" text,
    "created_at" timestamptz,
    "last_scanned_at" timestamptz,
    "sort_name" varchar(100) NOT NULL
);
INSERT INTO "__hinoki_3685e330" ("id", "team_id", "name", "version", "cpe", "ecosystem", "user_email", "description", "created_at", "last_scanned_at", "sort_name") SELECT a."id", u."id", a."name", a."version", a."cpe", a."ecosystem", a."user_email", a."description", a."created_at", a."last_scanned_at", a."sort_name" FROM "assets" a JOIN "users" u ON u."email" = a."user_email";
DROP TABLE "assets";
ALTER TABLE "__hinoki_3685e330" RENAME TO "assets";
CREATE INDEX "ix_assets_team_id_787c8be3" ON "assets" ("team_id");
CREATE INDEX "ix_assets_user_email_0ea77efd" ON "assets" ("user_email");
