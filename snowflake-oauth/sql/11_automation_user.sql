-- ===========================================================================================
-- An automation user that an Azure managed identity signs in as (workload identity
-- federation), and that may rotate key pairs of the service users it manages.
--
-- How sign-in works
--   The managed identity gets an Entra token for Snowflake's own multi-tenant app
--   (api://fd3f753b-eed3-462c-b6a7-a4b5bb650aad). Snowflake checks the token's issuer and
--   subject against WORKLOAD_IDENTITY below. There is no password, key or secret anywhere.
--   Prerequisite: Snowflake's app has a service principal in the tenant (infra/main.bicep,
--   enableSnowflakeWorkloadIdentity).
--
-- What it may do
--   Its role holds MODIFY PROGRAMMATIC AUTHENTICATION METHODS on each managed user, which is
--   exactly enough to ADD / REMOVE / SHOW named key pairs (and PATs) on that user. Verified:
--   the role is refused on any other user, and refused for other ALTER USER changes.
--   It does not own the managed users and cannot change their roles, grants or other settings.
--   One example managed user is created here; repeat the last GRANT for each real one.
--
--   snow sql -f sql/11_automation_user.sql \
--     -D "user=SVC_KVROTATE" -D "role=KVROTATE" \
--     -D "issuer=https://login.microsoftonline.com/<tenant-id>/v2.0" \
--     -D "subject=<managed identity object (principal) id>" \
--     -D "managed_user=SVC_EXAMPLE_KEYPAIR"
--
-- Runs as USERADMIN (owns the role and users it creates). Metadata only; no warehouse.
-- ===========================================================================================

USE ROLE USERADMIN;

CREATE ROLE IF NOT EXISTS <% role %>
  COMMENT = 'Rotates key pairs of the service users it is granted MODIFY PROGRAMMATIC AUTHENTICATION METHODS on. Managed by snowflake-entra-oauth.';
-- Roll up to USERADMIN (user management), not SYSADMIN: SYSADMIN is held by people's
-- application users, who should not be able to replace service users' keys.
GRANT ROLE <% role %> TO ROLE USERADMIN;

-- The (ISSUER, SUBJECT) pair must be unique in the account and can't be changed in place;
-- to point the user at another identity, remove the workload identity and add it again.
CREATE USER IF NOT EXISTS <% user %>
  TYPE = SERVICE
  WORKLOAD_IDENTITY = (
    TYPE = AZURE
    ISSUER = '<% issuer %>'
    SUBJECT = '<% subject %>'
  )
  DEFAULT_ROLE = <% role %>
  COMMENT = 'Azure managed identity <% subject %> (workload identity federation). Managed by snowflake-entra-oauth.';
GRANT ROLE <% role %> TO USER <% user %>;

-- Example managed service user: authenticates with a key pair that the automation user rotates.
CREATE USER IF NOT EXISTS <% managed_user %>
  TYPE = SERVICE
  COMMENT = 'Example: key pair rotated by <% user %>. Managed by snowflake-entra-oauth.';
GRANT MODIFY PROGRAMMATIC AUTHENTICATION METHODS ON USER <% managed_user %> TO ROLE <% role %>;

DESC USER <% user %>;
SHOW GRANTS TO ROLE <% role %>;
