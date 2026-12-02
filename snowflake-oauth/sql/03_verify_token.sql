-- ===========================================================================================
-- Diagnose a rejected token. Run as ACCOUNTADMIN (or a role with OWNERSHIP/USAGE on the
-- integration). Metadata only; no warehouse is used.
--
--   Don't pass the token with -D: it would show up in shell history and `ps`. With the token
--   in a 0600 file, printf (a shell builtin, so not visible in `ps`) feeds it on stdin:
--
--   printf "use role accountadmin;\nselect system\$verify_external_oauth_token('%s');\n" \
--     "$(cat token.txt)" | snow sql --stdin
--
--   Or paste it into a Snowsight worksheet you delete afterwards.
--
-- Output explains which check failed: issuer, audience, signature (JWS keys), expiry, scope,
-- or user mapping. The token is a credential valid for about an hour. When we checked
-- (2026-11-30), query history stored this statement with the argument masked ('☺☺☺☺☺');
-- check that yours does before relying on it.
-- Try `deploy.py verify` first: it compares the claims with DESC SECURITY INTEGRATION without
-- sending the token. Don't paste tokens into tickets, chat or shared worksheets.
-- ===========================================================================================

USE ROLE ACCOUNTADMIN;
SELECT SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN('<% token %>') AS verification;
