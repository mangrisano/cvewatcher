-- hinoki migration 0009-admin-codes
-- generated from the models; review it.

-- create table admin_codes
CREATE TABLE "admin_codes" (
    "code_hash" varchar(64) PRIMARY KEY,
    "user_id" UUID NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "expires_at" timestamptz NOT NULL,
    "attempts" integer NOT NULL
);
CREATE INDEX "ix_admin_codes_user_id_362c3087" ON "admin_codes" ("user_id");
