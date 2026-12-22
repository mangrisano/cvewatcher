-- hinoki migration 0006-token-permissions
-- generated from the models (SQLite); reviewed: tokens go to the personal team of
-- their user (same id) with what their scope allowed.

-- rebuild table api_tokens
CREATE TABLE "__hinoki_52ad601e" (
    "id" UUID PRIMARY KEY,
    "user_id" UUID NOT NULL REFERENCES "users" ("id") ON DELETE CASCADE,
    "team_id" UUID NOT NULL REFERENCES "teams" ("id") ON DELETE CASCADE,
    "name" varchar(100) NOT NULL,
    "token_hash" varchar(64) NOT NULL UNIQUE,
    "hint" varchar(4) NOT NULL,
    "permissions" varchar(200) NOT NULL,
    "created_at" timestamptz NOT NULL,
    "expires_at" timestamptz NOT NULL,
    "last_used_at" timestamptz
);
INSERT INTO "__hinoki_52ad601e" ("id", "user_id", "team_id", "name", "token_hash", "hint", "permissions", "created_at", "expires_at", "last_used_at") SELECT "id", "user_id", "user_id", "name", "token_hash", "hint", CASE "scope" WHEN 'write' THEN 'sbom:check findings:read findings:triage assets:write scan:run' ELSE 'sbom:check findings:read' END, "created_at", "expires_at", "last_used_at" FROM "api_tokens";
DROP TABLE "api_tokens";
ALTER TABLE "__hinoki_52ad601e" RENAME TO "api_tokens";
CREATE INDEX "ix_api_tokens_user_id_5eead90d" ON "api_tokens" ("user_id");
CREATE INDEX "ix_api_tokens_team_id_f8e044a6" ON "api_tokens" ("team_id");
