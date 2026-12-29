-- hinoki migration 0009-projects
-- generated from the models; reviewed: the NOT NULL column gets the model's
-- default so it can be added to a table with rows. Both dialects.

-- create table projects
CREATE TABLE "projects" (
    "id" uuid PRIMARY KEY,
    "team_id" uuid NOT NULL REFERENCES "teams" ("id") ON DELETE CASCADE,
    "name" varchar(100) NOT NULL,
    "sort_name" varchar(100) NOT NULL,
    "created_at" timestamptz NOT NULL,
    "last_import_at" timestamptz,
    UNIQUE ("team_id", "sort_name")
);

-- create table project_assets
CREATE TABLE "project_assets" (
    "id" uuid PRIMARY KEY,
    "project_id" uuid NOT NULL REFERENCES "projects" ("id") ON DELETE CASCADE,
    "asset_id" uuid NOT NULL REFERENCES "assets" ("id") ON DELETE CASCADE,
    UNIQUE ("project_id", "asset_id")
);
CREATE INDEX "ix_project_assets_asset_id_2d1bc600" ON "project_assets" ("asset_id");

-- add assets.archived_at
ALTER TABLE "assets" ADD COLUMN "archived_at" timestamptz;

-- add assets.standalone
ALTER TABLE "assets" ADD COLUMN "standalone" boolean NOT NULL DEFAULT TRUE;

-- Imported from an SBOM so far, not chosen one by one: the next import of its
-- project may archive them. Until a project uses them nothing changes.
UPDATE "assets" SET "standalone" = FALSE
    WHERE "description" LIKE 'Imported from SBOM: %';
