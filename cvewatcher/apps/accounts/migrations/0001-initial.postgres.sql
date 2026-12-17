-- hinoki migration 0001-initial (PostgreSQL)
-- The portable 0001-initial.sql plus the upgrade of a CVE Watcher 2.x database.
--
-- A database created by 2.x (Alembic, at the 2.14 head b4c5d6e7f8a9; any
-- other revision is refused) already has these
-- tables. The block below brings them to what the models declare; on a new
-- database it does nothing and the CREATE ... IF NOT EXISTS statements after
-- it create every table. Back up a 2.x database before applying this.

-- Every statement inside the DO block ends with a comment: Hinoki's migration
-- splitter ends a statement at any line that ends with ';' (0.1.0rc1).
DO $$
BEGIN
    IF to_regclass('public.users') IS NOT NULL
       AND to_regclass('public.alembic_version') IS NOT NULL THEN
        -- Only the 2.14 schema is converted: anything older stops here, untouched.
        IF (SELECT version_num FROM alembic_version LIMIT 1)
           IS DISTINCT FROM 'b4c5d6e7f8a9' THEN
            -- CVW01 lets `python -m cvewatcher.migrate` name the reason.
            RAISE EXCEPTION 'CVE Watcher 3.0 upgrades a 2.14 database: upgrade to 2.14.x and start it once first' USING ERRCODE = 'CVW01';  -- in DO
        END IF;  -- in DO
        -- users: 2.x used an integer and unique indexes instead of constraints.
        ALTER TABLE users ALTER COLUMN session_version TYPE bigint;  -- in DO
        ALTER TABLE users ALTER COLUMN session_version DROP DEFAULT;  -- in DO
        ALTER TABLE users ALTER COLUMN email_verified DROP DEFAULT;  -- in DO
        ALTER TABLE users ALTER COLUMN created_at DROP DEFAULT;  -- in DO
        DROP INDEX IF EXISTS ix_users_id;  -- in DO
        DROP INDEX IF EXISTS ix_users_email;  -- in DO
        DROP INDEX IF EXISTS ix_users_username;  -- in DO
        ALTER TABLE users ADD CONSTRAINT users_username_key UNIQUE (username);  -- in DO
        ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);  -- in DO

        ALTER TABLE user_identities ALTER COLUMN created_at DROP DEFAULT;  -- in DO
        ALTER INDEX IF EXISTS ix_user_identities_user_id
            RENAME TO ix_user_identities_user_id_a33c9321;  -- in DO
        ALTER INDEX IF EXISTS ix_password_reset_tokens_user_id
            RENAME TO ix_password_reset_tokens_user_id_e0ed27da;  -- in DO
        ALTER INDEX IF EXISTS ix_email_verification_tokens_user_id
            RENAME TO ix_email_verification_tokens_user_id_8f7b13cf;  -- in DO

        -- notification_preferences: 2.x keyed it by user_id; it gets its own id.
        ALTER TABLE notification_preferences ADD COLUMN id uuid;  -- in DO
        UPDATE notification_preferences SET id = gen_random_uuid();  -- in DO
        ALTER TABLE notification_preferences ALTER COLUMN id SET NOT NULL;  -- in DO
        ALTER TABLE notification_preferences
            DROP CONSTRAINT notification_preferences_pkey;  -- in DO
        ALTER TABLE notification_preferences ADD PRIMARY KEY (id);  -- in DO
        ALTER TABLE notification_preferences
            ADD CONSTRAINT notification_preferences_user_id_key UNIQUE (user_id);  -- in DO
        ALTER TABLE notification_preferences ALTER COLUMN min_severity DROP DEFAULT;  -- in DO
        ALTER TABLE notification_preferences ALTER COLUMN always_kev DROP DEFAULT;  -- in DO
        ALTER TABLE notification_preferences ALTER COLUMN escalations DROP DEFAULT;  -- in DO
        ALTER TABLE notification_preferences ALTER COLUMN updated_at DROP DEFAULT;  -- in DO
    END IF;  -- in DO
END
$$;

-- create table users
CREATE TABLE IF NOT EXISTS "users" (
    "id" uuid PRIMARY KEY,
    "username" varchar(50) NOT NULL UNIQUE,
    "email" varchar(100) NOT NULL UNIQUE,
    "password_hash" varchar(255),
    "created_at" timestamptz,
    "session_version" bigint NOT NULL,
    "email_verified" boolean NOT NULL
);

-- create table revoked_tokens
CREATE TABLE IF NOT EXISTS "revoked_tokens" (
    "jti" varchar(64) PRIMARY KEY,
    "expires_at" timestamptz NOT NULL
);

-- create table user_identities
CREATE TABLE IF NOT EXISTS "user_identities" (
    "id" uuid PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "issuer" varchar(255) NOT NULL,
    "subject" varchar(255) NOT NULL,
    "created_at" timestamptz,
    UNIQUE ("issuer", "subject")
);
CREATE INDEX IF NOT EXISTS "ix_user_identities_user_id_a33c9321" ON "user_identities" ("user_id");

-- create table password_reset_tokens
CREATE TABLE IF NOT EXISTS "password_reset_tokens" (
    "token_hash" varchar(64) PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "expires_at" timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS "ix_password_reset_tokens_user_id_e0ed27da" ON "password_reset_tokens" ("user_id");

-- create table email_verification_tokens
CREATE TABLE IF NOT EXISTS "email_verification_tokens" (
    "token_hash" varchar(64) PRIMARY KEY,
    "user_id" uuid NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "expires_at" timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS "ix_email_verification_tokens_user_id_8f7b13cf" ON "email_verification_tokens" ("user_id");

-- create table notification_preferences
CREATE TABLE IF NOT EXISTS "notification_preferences" (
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
