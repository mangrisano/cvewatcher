-- hinoki migration 0007-service-checks
-- generated from the models; review it.

-- create table service_checks
CREATE TABLE "service_checks" (
    "name" varchar(20) PRIMARY KEY,
    "ok_at" timestamptz,
    "failed_at" timestamptz
);
