-- hinoki migration 0001-initial
-- generated from the models; review it.

-- create table assets
CREATE TABLE "assets" (
    "id" uuid PRIMARY KEY,
    "name" varchar(100) NOT NULL,
    "version" varchar(50),
    "cpe" varchar(255),
    "ecosystem" varchar(50),
    "user_email" varchar(100) NOT NULL,
    "description" text,
    "created_at" timestamptz,
    "last_scanned_at" timestamptz
);
CREATE INDEX "ix_assets_user_email_0ea77efd" ON "assets" ("user_email");

-- create table cves
CREATE TABLE "cves" (
    "id" varchar(64) PRIMARY KEY,
    "summary" text,
    "severity" varchar(20),
    "score" double precision,
    "publish_date" timestamptz,
    "modified_date" timestamptz,
    "affected_products" jsonb,
    "kev" boolean,
    "epss" double precision
);
CREATE INDEX "ix_cves_publish_date_138e94b8" ON "cves" ("publish_date");

-- create table asset_cves
CREATE TABLE "asset_cves" (
    "id" uuid PRIMARY KEY,
    "asset_id" uuid NOT NULL REFERENCES "assets" ("id") ON DELETE CASCADE,
    "cve_id" text NOT NULL REFERENCES "cves" ("id") ON DELETE CASCADE,
    "first_seen" timestamptz,
    "status" varchar(20) NOT NULL,
    "notes" text,
    "updated_at" timestamptz,
    "kev" boolean,
    "severity" varchar(20),
    "last_seen" timestamptz,
    "relevance_reason" text,
    UNIQUE ("asset_id", "cve_id")
);
CREATE INDEX "ix_asset_cves_cve_id_05f8e86b" ON "asset_cves" ("cve_id");
