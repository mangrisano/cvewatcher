-- hinoki migration 0007-team-notifications
-- generated from the models; review it.

-- create table team_notifications
CREATE TABLE "team_notifications" (
    "id" UUID PRIMARY KEY,
    "team_id" UUID NOT NULL UNIQUE REFERENCES "teams" ("id") ON DELETE CASCADE,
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
