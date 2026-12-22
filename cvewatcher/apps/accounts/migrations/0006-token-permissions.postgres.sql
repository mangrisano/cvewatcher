-- hinoki migration 0006-token-permissions (PostgreSQL)
-- generated from the models; reviewed: tokens go to the personal team of their
-- user (same id) with what their scope allowed. SQLite rebuilds the table instead.

ALTER TABLE "api_tokens" ADD COLUMN "team_id" uuid REFERENCES "teams" ("id") ON DELETE CASCADE;
ALTER TABLE "api_tokens" ADD COLUMN "permissions" varchar(200);
UPDATE "api_tokens" SET "team_id" = "user_id", "permissions" = CASE "scope" WHEN 'write' THEN 'sbom:check findings:read findings:triage assets:write scan:run' ELSE 'sbom:check findings:read' END;
ALTER TABLE "api_tokens" ALTER COLUMN "team_id" SET NOT NULL;
ALTER TABLE "api_tokens" ALTER COLUMN "permissions" SET NOT NULL;
ALTER TABLE "api_tokens" DROP COLUMN "scope";

-- index api_tokens (team_id)
CREATE INDEX "ix_api_tokens_team_id_f8e044a6" ON "api_tokens" ("team_id");
