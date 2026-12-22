-- hinoki migration 0010-two-factor
-- generated from the models; review it.

-- create table two_factor
CREATE TABLE "two_factor" (
    "id" UUID PRIMARY KEY,
    "user_id" UUID NOT NULL UNIQUE REFERENCES "users" ("id") ON DELETE CASCADE,
    "secret" text,
    "pending_secret" text,
    "pending_until" timestamptz,
    "last_step" integer NOT NULL,
    "attempts" integer NOT NULL,
    "attempts_since" timestamptz NOT NULL
);

-- create table recovery_codes
CREATE TABLE "recovery_codes" (
    "code_hash" varchar(64) PRIMARY KEY,
    "user_id" UUID NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE
);
CREATE INDEX "ix_recovery_codes_user_id_e9f3b77c" ON "recovery_codes" ("user_id");
