-- hinoki migration 0002-lowercase-emails
-- written by hand: data only, the schema is unchanged.

-- 3.x stores emails lowercased (User.email refuses anything else), so an
-- account is found by a plain lookup. 2.x matched emails case-insensitively
-- and could store capitals; lowercase them. Two 2.x accounts that differ only
-- by case cannot exist (2.x refused the second at sign-up), so the unique
-- constraint holds. Tokens issued before carry the old email: those users
-- sign in again.
UPDATE "users" SET "email" = LOWER("email") WHERE "email" <> LOWER("email");
