-- hinoki migration 0003-lowercase-asset-owners
-- written by hand: data only, the schema is unchanged.

-- Assets belong to a user by the exact email string; follow accounts 0002,
-- which lowercased users.email.
UPDATE "assets" SET "user_email" = LOWER("user_email")
WHERE "user_email" <> LOWER("user_email");
