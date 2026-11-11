-- ===========================================================================================
-- Remove everything sql/01, 10 and 11 created. Sessions relying on the integration stop
-- working immediately; administrator users and their other sign-in methods are untouched.
--
--   snow sql -f sql/99_teardown.sql -D "integration_name=ENTRA_EXTERNAL_OAUTH" \
--     -D "app_user=JANE_APP" -D "automation_user=SVC_KVROTATE" -D "automation_role=KVROTATE" \
--     -D "managed_user=SVC_EXAMPLE_KEYPAIR"
-- ===========================================================================================

USE ROLE USERADMIN;
DROP USER IF EXISTS <% managed_user %>;
DROP USER IF EXISTS <% automation_user %>;
DROP ROLE IF EXISTS <% automation_role %>;
DROP USER IF EXISTS <% app_user %>;

USE ROLE ACCOUNTADMIN;
DROP SECURITY INTEGRATION IF EXISTS <% integration_name %>;
