-- hinoki migration 0004-sort-keys
-- generated from the models; reviewed: each NOT NULL column gets the model's
-- default so it can be added to tables with rows, then the existing rows get
-- the values before_save keeps (Asset.before_save, Cve.before_save).

-- add assets.sort_name
ALTER TABLE "assets" ADD COLUMN "sort_name" varchar(100) NOT NULL DEFAULT '';

-- add cves.severity_rank
ALTER TABLE "cves" ADD COLUMN "severity_rank" bigint NOT NULL DEFAULT 0;

-- add cves.in_kev
ALTER TABLE "cves" ADD COLUMN "in_kev" boolean NOT NULL DEFAULT FALSE;

-- add cves.score_rank
ALTER TABLE "cves" ADD COLUMN "score_rank" double precision NOT NULL DEFAULT -1;

-- add cves.epss_rank
ALTER TABLE "cves" ADD COLUMN "epss_rank" double precision NOT NULL DEFAULT -1;

-- add cves.has_publish_date
ALTER TABLE "cves" ADD COLUMN "has_publish_date" boolean NOT NULL DEFAULT FALSE;

-- Existing rows, as before_save computes them; both dialects.
UPDATE "assets" SET "sort_name" = LOWER("name");

UPDATE "cves" SET
    "severity_rank" = CASE UPPER(COALESCE("severity", ''))
        WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3
        WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END,
    "in_kev" = CASE WHEN "kev" THEN TRUE ELSE FALSE END,
    "score_rank" = COALESCE("score", -1),
    "epss_rank" = COALESCE("epss", -1),
    "has_publish_date" = CASE WHEN "publish_date" IS NULL THEN FALSE ELSE TRUE END;
