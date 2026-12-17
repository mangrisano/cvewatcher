-- hinoki migration 0001-initial (PostgreSQL)
-- The portable 0001-initial.sql plus the upgrade of a CVE Watcher 2.x database.
--
-- A database created by 2.x (Alembic, at the 2.14 head) already has these
-- tables. The block below brings them to what the models declare and removes
-- Alembic's ledger; on a new database it does nothing and the
-- CREATE ... IF NOT EXISTS statements after it create every table. Back up a
-- 2.x database before applying this.

-- Every statement inside the DO block ends with a comment: Hinoki's migration
-- splitter ends a statement at any line that ends with ';' (0.1.0rc1).
DO $$
BEGIN
    IF to_regclass('public.assets') IS NOT NULL
       AND to_regclass('public.alembic_version') IS NOT NULL THEN
        ALTER TABLE assets ALTER COLUMN created_at DROP DEFAULT;  -- in DO
        DROP INDEX IF EXISTS ix_assets_id;  -- in DO
        ALTER INDEX IF EXISTS ix_assets_user_email
            RENAME TO ix_assets_user_email_0ea77efd;  -- in DO

        -- cves: 2.x stored naive UTC timestamps and plain json.
        ALTER TABLE cves ALTER COLUMN publish_date TYPE timestamptz
            USING publish_date AT TIME ZONE 'UTC';  -- in DO
        ALTER TABLE cves ALTER COLUMN modified_date TYPE timestamptz
            USING modified_date AT TIME ZONE 'UTC';  -- in DO
        ALTER TABLE cves ALTER COLUMN modified_date DROP DEFAULT;  -- in DO
        ALTER TABLE cves ALTER COLUMN affected_products TYPE jsonb
            USING affected_products::jsonb;  -- in DO
        ALTER INDEX IF EXISTS ix_cves_publish_date
            RENAME TO ix_cves_publish_date_138e94b8;  -- in DO

        -- asset_cves: 2.x keyed it by (asset_id, cve_id); it gets its own id.
        ALTER TABLE asset_cves ADD COLUMN id uuid;  -- in DO
        UPDATE asset_cves SET id = gen_random_uuid();  -- in DO
        ALTER TABLE asset_cves ALTER COLUMN id SET NOT NULL;  -- in DO
        ALTER TABLE asset_cves DROP CONSTRAINT asset_cves_pkey;  -- in DO
        ALTER TABLE asset_cves ADD PRIMARY KEY (id);  -- in DO
        ALTER TABLE asset_cves
            ADD CONSTRAINT asset_cves_asset_id_cve_id_key UNIQUE (asset_id, cve_id);  -- in DO
        ALTER TABLE asset_cves ALTER COLUMN first_seen DROP DEFAULT;  -- in DO
        ALTER TABLE asset_cves ALTER COLUMN status DROP DEFAULT;  -- in DO
        ALTER TABLE asset_cves ALTER COLUMN updated_at DROP DEFAULT;  -- in DO
    END IF;  -- in DO
    -- Alembic's ledger is no longer read; Hinoki keeps its own.
    DROP TABLE IF EXISTS alembic_version;  -- in DO
END
$$;

-- create table assets
CREATE TABLE IF NOT EXISTS "assets" (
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
CREATE INDEX IF NOT EXISTS "ix_assets_user_email_0ea77efd" ON "assets" ("user_email");

-- create table cves
CREATE TABLE IF NOT EXISTS "cves" (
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
CREATE INDEX IF NOT EXISTS "ix_cves_publish_date_138e94b8" ON "cves" ("publish_date");

-- create table asset_cves
CREATE TABLE IF NOT EXISTS "asset_cves" (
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
CREATE INDEX IF NOT EXISTS "ix_asset_cves_cve_id_05f8e86b" ON "asset_cves" ("cve_id");
