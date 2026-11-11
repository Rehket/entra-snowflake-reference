-- ===========================================================================================
-- Diagnose a rejected token. Run as ACCOUNTADMIN (or a role with OWNERSHIP/USAGE on the
-- integration). Metadata only; no warehouse is used.
--
--   snow sql -f sql/03_verify_token.sql -D "token=<access token>"
--
-- Output explains which check failed: issuer, audience, signature (JWS keys), expiry, scope,
-- or user mapping. The token is a credential valid for about an hour, and this statement puts
-- it in query history, where anyone who can read that history can use it until it expires.
-- Try `deploy.py verify` first: it compares the claims with DESC SECURITY INTEGRATION without
-- sending the token. Don't paste tokens into tickets, chat or shared worksheets.
-- ===========================================================================================

USE ROLE ACCOUNTADMIN;
SELECT SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN('<% token %>') AS verification;
