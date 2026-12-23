-- hinoki migration 0008-service-alerts
-- generated from the models; review it.

-- add service_checks.down_since
ALTER TABLE "service_checks" ADD COLUMN "down_since" timestamptz;

-- add service_checks.alerted_at
ALTER TABLE "service_checks" ADD COLUMN "alerted_at" timestamptz;
