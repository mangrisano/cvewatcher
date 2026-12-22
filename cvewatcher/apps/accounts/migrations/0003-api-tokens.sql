-- hinoki migration 0003-api-tokens
-- generated from the models; review it.

-- create table api_tokens
CREATE TABLE "api_tokens" (
    "id" UUID PRIMARY KEY,
    "user_id" UUID NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "name" varchar(100) NOT NULL,
    "token_hash" varchar(64) NOT NULL UNIQUE,
    "hint" varchar(4) NOT NULL,
    "scope" varchar(10) NOT NULL,
    "created_at" timestamptz NOT NULL,
    "expires_at" timestamptz NOT NULL,
    "last_used_at" timestamptz
);
CREATE INDEX "ix_api_tokens_user_id_5eead90d" ON "api_tokens" ("user_id");
