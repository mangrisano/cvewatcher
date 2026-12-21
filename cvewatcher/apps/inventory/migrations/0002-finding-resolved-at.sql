-- hinoki migration 0002-finding-resolved-at
-- generated from the models; review it.

-- add asset_cves.resolved_at
ALTER TABLE "asset_cves" ADD COLUMN "resolved_at" timestamptz;

-- Findings already hidden (triaged ones the asset's last complete scan did
-- not see) were resolved by that scan. Written by hand; both dialects.
UPDATE "asset_cves" SET "resolved_at" = (
    SELECT a."last_scanned_at" FROM "assets" a WHERE a."id" = "asset_cves"."asset_id"
)
WHERE EXISTS (
    SELECT 1 FROM "assets" a
    WHERE a."id" = "asset_cves"."asset_id"
      AND a."last_scanned_at" IS NOT NULL
      AND ("asset_cves"."last_seen" IS NULL
           OR "asset_cves"."last_seen" < a."last_scanned_at")
);
