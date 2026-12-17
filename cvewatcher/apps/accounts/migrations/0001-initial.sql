-- hinoki migration 0001-initial
-- generated from the models; review it.

-- create table users
CREATE TABLE "users" (
    "id" uuid PRIMARY KEY,
    "username" varchar(50) NOT NULL UNIQUE,
    "email" varchar(100) NOT NULL UNIQUE,
    "password_hash" varchar(255),
    "created_at" timestamptz,
    "session_version" bigint NOT NULL,
    "email_verified" boolean NOT NULL
);

-- create table revoked_tokens
CREATE TABLE "revoked_tokens" (
    "jti" varchar(64) PRIMARY KEY,
    "expires_at" timestamptz NOT NULL
);

-- create table user_identities
CREATE TABLE "user_identities" (
    "id" uuid PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "issuer" varchar(255) NOT NULL,
    "subject" varchar(255) NOT NULL,
    "created_at" timestamptz,
    UNIQUE ("issuer", "subject")
);
CREATE INDEX "ix_user_identities_user_id_a33c9321" ON "user_identities" ("user_id");

-- create table password_reset_tokens
CREATE TABLE "password_reset_tokens" (
    "token_hash" varchar(64) PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "expires_at" timestamptz NOT NULL
);
CREATE INDEX "ix_password_reset_tokens_user_id_e0ed27da" ON "password_reset_tokens" ("user_id");

-- create table email_verification_tokens
CREATE TABLE "email_verification_tokens" (
    "token_hash" varchar(64) PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "expires_at" timestamptz NOT NULL
);
CREATE INDEX "ix_email_verification_tokens_user_id_8f7b13cf" ON "email_verification_tokens" ("user_id");

-- create table notification_preferences
CREATE TABLE "notification_preferences" (
    "id" uuid PRIMARY KEY,
    "user_id" uuid NOT NULL UNIQUE REFERENCES "users" ("id") ON DELETE CASCADE,
    "min_severity" varchar(10) NOT NULL,
    "always_kev" boolean NOT NULL,
    "escalations" boolean NOT NULL,
    "slack_webhook_url" text,
    "teams_webhook_url" text,
    "discord_webhook_url" text,
    "telegram_bot_token" text,
    "telegram_chat_id" varchar(64),
    "updated_at" timestamptz
);
