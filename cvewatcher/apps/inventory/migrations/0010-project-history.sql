-- hinoki migration 0010-project-history
-- generated from the models; review it.

-- create table project_past_assets
CREATE TABLE "project_past_assets" (
    "id" uuid PRIMARY KEY,
    "project_id" uuid NOT NULL REFERENCES "projects" ("id") ON DELETE CASCADE,
    "asset_id" uuid NOT NULL REFERENCES "assets" ("id") ON DELETE CASCADE,
    "added_at" timestamptz,
    "removed_at" timestamptz NOT NULL
);
CREATE INDEX "ix_project_past_assets_project_id_67b63cf5" ON "project_past_assets" ("project_id");
CREATE INDEX "ix_project_past_assets_asset_id_903013ab" ON "project_past_assets" ("asset_id");

-- add project_assets.added_at
ALTER TABLE "project_assets" ADD COLUMN "added_at" timestamptz;
