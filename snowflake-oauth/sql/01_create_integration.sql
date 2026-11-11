-- ===========================================================================================
-- Snowflake External OAuth with Microsoft Entra ID (EXTERNAL_OAUTH_TYPE = AZURE)
--
-- What this does
--   Creates ONE security integration that lets Snowflake accept access tokens issued by the
--   customer's Entra tenant for the "Snowflake OAuth Resource" app. A token is mapped to an
--   existing Snowflake user by its `upn` claim; the session then runs as that user with that
--   user's own roles. Nothing here creates users, roles, grants or warehouses, and no query
--   in this file uses a warehouse.
--
-- Who runs it
--   A Snowflake administrator with ACCOUNTADMIN (or a role granted CREATE INTEGRATION).
--
-- How to run it
--   With the Snowflake CLI, values are passed as template variables:
--     snow sql -f sql/01_create_integration.sql \
--       -D "integration_name=ENTRA_EXTERNAL_OAUTH" \
--       -D "issuer=https://login.microsoftonline.com/<tenant-id>/v2.0" \
--       -D "jws_keys_url=https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys" \
--       -D "audience=<client id of the Snowflake OAuth Resource app>" \
--       -D "mapping_attribute=LOGIN_NAME"
--   Or replace each <% name %> placeholder by hand and run it in a worksheet.
--   The Entra administrator supplies every value (handoff.env); none of them is a secret.
--
-- Values, and how they must match the token (all case-sensitive, exact):
--   issuer            = the token's `iss` claim. v2 tokens: https://login.microsoftonline.com/<tenant>/v2.0
--                       v1 tokens: https://sts.windows.net/<tenant>/  (trailing slash included)
--   jws_keys_url      = Entra's signing-key endpoint for the tenant.
--   audience          = the token's `aud` claim. v2 tokens: the resource app's client ID (GUID);
--                       v1 tokens: its identifier URI (api://<tenant>/snowflake-oauth-resource).
--   mapping_attribute = LOGIN_NAME     -> user's LOGIN_NAME must equal their Entra UPN (recommended)
--                       EMAIL_ADDRESS  -> user's EMAIL must equal their Entra UPN (emails must be unique)
--
-- Re-running: CREATE OR REPLACE makes the integration match these values every time (a rerun
-- with a corrected issuer, audience or mapping attribute applies it). Sessions already open
-- are unaffected; new sign-ins use the replaced integration. No grants exist on it to lose.
-- ===========================================================================================

USE ROLE ACCOUNTADMIN;

CREATE OR REPLACE SECURITY INTEGRATION <% integration_name %>
  TYPE = EXTERNAL_OAUTH
  ENABLED = TRUE
  EXTERNAL_OAUTH_TYPE = AZURE
  EXTERNAL_OAUTH_ISSUER = '<% issuer %>'
  EXTERNAL_OAUTH_JWS_KEYS_URL = '<% jws_keys_url %>'
  EXTERNAL_OAUTH_AUDIENCE_LIST = ('<% audience %>')
  -- The token claim that identifies the user, and the Snowflake user attribute it must equal.
  EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'upn'
  EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = '<% mapping_attribute %>'
  -- Tokens carry the scope session:role-any, meaning "the user's own default role". ENABLE
  -- lets that scope work and lets the user's DEFAULT_SECONDARY_ROLES activate.
  EXTERNAL_OAUTH_ANY_ROLE_MODE = 'ENABLE'
  -- EXTERNAL_OAUTH_BLOCKED_ROLES_LIST is left at its default, which blocks ACCOUNTADMIN,
  -- ORGADMIN, GLOBALORGADMIN and SECURITYADMIN as the primary role through this integration.
  COMMENT = 'Entra ID External OAuth: delegated (on-behalf-of) user access. Managed by snowflake-entra-oauth.';

-- Show the result so the reviewer can compare it with the values above.
DESC SECURITY INTEGRATION <% integration_name %>;
