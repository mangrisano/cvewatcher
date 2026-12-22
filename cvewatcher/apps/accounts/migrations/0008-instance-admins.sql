-- hinoki migration 0008-instance-admins
-- reviewed: columns are added with a default instead of rebuilding "users", which
-- most tables reference. The oldest account becomes an instance admin.

ALTER TABLE "users" ADD COLUMN "is_admin" boolean NOT NULL DEFAULT false;
ALTER TABLE "users" ADD COLUMN "last_team_id" uuid;
UPDATE "users" SET "is_admin" = true WHERE "id" = (SELECT "id" FROM "users" WHERE "email_verified" ORDER BY CASE WHEN "created_at" IS NULL THEN 1 ELSE 0 END, "created_at", "id" LIMIT 1);
