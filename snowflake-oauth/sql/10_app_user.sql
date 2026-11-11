-- ===========================================================================================
-- A Snowflake user for one person's APPLICATION sign-ins, without administrator roles.
--
-- Why a separate user
--   External OAuth sessions get the user's default role plus, with DEFAULT_SECONDARY_ROLES =
--   ('ALL'), every other role granted to the user. The integration's blocked-roles list only
--   stops ACCOUNTADMIN/SECURITYADMIN from being the PRIMARY role, so an administrator signing
--   in through the application would still carry those roles as secondary roles. People who
--   administer Snowflake therefore keep their administrator user for Snowsight, and get a
--   second, non-administrator user that their Entra identity maps to.
--
-- How the mapping works
--   The integration maps the token's `upn` to LOGIN_NAME (mapping_attribute = LOGIN_NAME), so
--   this user's LOGIN_NAME is the person's Entra UPN. The administrator user keeps its own
--   LOGIN_NAME and is never reached through the application.
--
-- No password is set: this user can only sign in through External OAuth (and SSO, if the
-- account adds it later). All of the person's normal roles go here; only admin roles don't.
--
--   snow sql -f sql/10_app_user.sql -D "user=JANE_APP" -D "upn=jane@contoso.com" -D "role=SYSADMIN"
--
-- Runs as USERADMIN (create user) and SECURITYADMIN (grant a system-defined role). Metadata only.
-- ===========================================================================================

USE ROLE USERADMIN;

CREATE USER IF NOT EXISTS <% user %>
  TYPE = PERSON
  LOGIN_NAME = '<% upn %>'
  COMMENT = 'Application sign-ins (Entra External OAuth) for <% upn %>. No admin roles. Managed by snowflake-entra-oauth.';

-- Converge on re-run (CREATE ... IF NOT EXISTS leaves an existing user untouched).
ALTER USER <% user %> SET
  LOGIN_NAME = '<% upn %>'
  DEFAULT_ROLE = <% role %>
  DEFAULT_SECONDARY_ROLES = ('ALL');

USE ROLE SECURITYADMIN;
GRANT ROLE <% role %> TO USER <% user %>;

-- Must list no ACCOUNTADMIN, SECURITYADMIN, USERADMIN or ORGADMIN.
SHOW GRANTS TO USER <% user %>;
