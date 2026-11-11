-- ===========================================================================================
-- Diagnose a rejected token. Run as ACCOUNTADMIN (or a role with OWNERSHIP/USAGE on the
-- integration). Metadata only; no warehouse is used.
--
--   snow sql -f sql/03_verify_token.sql -D "token=<access token>"
--
-- Output explains which check failed: issuer, audience, signature (JWS keys), expiry, scope,
-- or user mapping. The token is a credential valid for about an hour: don't paste it into
-- tickets or chat, and prefer letting deploy.py run this for you (it passes the token from a
-- 0600 temp file and never prints it).
-- ===========================================================================================

USE ROLE ACCOUNTADMIN;
SELECT SYSTEM$VERIFY_EXTERNAL_OAUTH_TOKEN('<% token %>') AS verification;
