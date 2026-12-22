-- hinoki migration 0005-invitations
-- generated from the models; review it.

-- create table invitations
CREATE TABLE "invitations" (
    "id" UUID PRIMARY KEY,
    "team_id" UUID NOT NULL REFERENCES "teams" ("id") ON DELETE CASCADE,
    "email" varchar(100) NOT NULL,
    "role" varchar(10) NOT NULL,
    "token_hash" varchar(64) NOT NULL UNIQUE,
    "emailed" boolean NOT NULL,
    "created_at" timestamptz NOT NULL,
    "expires_at" timestamptz NOT NULL,
    UNIQUE ("team_id", "email")
);
