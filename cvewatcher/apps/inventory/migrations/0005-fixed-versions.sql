-- hinoki migration 0005-fixed-versions
-- generated from the models; review it.

-- add asset_cves.fixed_versions
ALTER TABLE "asset_cves" ADD COLUMN "fixed_versions" jsonb;
