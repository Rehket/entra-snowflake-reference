-- ===========================================================================================
-- One-time bootstrap: the roles, the DCM project object, and the two service users that
-- GitHub Actions signs in as. Run by a person with ACCOUNTADMIN. Metadata only; no warehouse.
--
--   snow sql -f bootstrap/snowflake.sql \
--     -D "issuer=https://login.microsoftonline.com/<tenant-id>/v2.0" \
--     -D "plan_subject=<plan identity principalId>" \
--     -D "deploy_subject=<deploy identity principalId>"
--
-- (principalId values: outputs of infra/main.bicep.) Re-running is safe.
--
-- What each role may do
--   DCM_ADMIN    Owns the DCM project, so it alone can DEPLOY. Creates the roles and databases
--                the definitions declare, and owns them. Rolls up to SECURITYADMIN, which
--                fewer people hold than SYSADMIN.
--                Deliberately has no MANAGE GRANTS: it can grant privileges only on objects it
--                owns. Add MANAGE GRANTS (or container-level MANAGE GRANTS) when the
--                definitions start granting on objects created outside this project.
--   DCM_PLANNER  PLAN on the project. PLAN runs with the owner's privileges but changes
--                nothing, so pull requests can see exactly what a merge would do.
-- ===========================================================================================

USE ROLE USERADMIN;

CREATE ROLE IF NOT EXISTS DCM_ADMIN
  COMMENT = 'Owns and deploys the DCM project DCM.PROJECTS.ACCESS_CONTROL.';
CREATE ROLE IF NOT EXISTS DCM_PLANNER
  COMMENT = 'Plans the DCM project DCM.PROJECTS.ACCESS_CONTROL. Cannot deploy.';
GRANT ROLE DCM_ADMIN TO ROLE SECURITYADMIN;
GRANT ROLE DCM_PLANNER TO ROLE DCM_ADMIN;

USE ROLE SECURITYADMIN;
GRANT CREATE ROLE ON ACCOUNT TO ROLE DCM_ADMIN;
-- SECURITYADMIN is refused this one ("Insufficient privileges"), so ACCOUNTADMIN grants it.
USE ROLE ACCOUNTADMIN;
GRANT CREATE DATABASE ON ACCOUNT TO ROLE DCM_ADMIN;

-- The database holding the project object. DCM_ADMIN owns it, but the definitions don't
-- declare it, so no deployment can drop it.
USE ROLE DCM_ADMIN;
CREATE DATABASE IF NOT EXISTS DCM
  COMMENT = 'Holds DCM project objects. Not managed by DCM itself.';
CREATE SCHEMA IF NOT EXISTS DCM.PROJECTS;
CREATE DCM PROJECT IF NOT EXISTS DCM.PROJECTS.ACCESS_CONTROL
  COMMENT = 'Roles, database roles and grants from your repository.';

GRANT USAGE ON DATABASE DCM TO ROLE DCM_PLANNER;
GRANT USAGE ON SCHEMA DCM.PROJECTS TO ROLE DCM_PLANNER;
GRANT PLAN ON DCM PROJECT DCM.PROJECTS.ACCESS_CONTROL TO ROLE DCM_PLANNER;

-- Service users for GitHub Actions (workload identity federation, no password or key).
-- The (ISSUER, SUBJECT) pair must be unique in the account.
USE ROLE USERADMIN;

CREATE USER IF NOT EXISTS SVC_DCM_PLAN
  TYPE = SERVICE
  WORKLOAD_IDENTITY = (TYPE = AZURE ISSUER = '<% issuer %>' SUBJECT = '<% plan_subject %>')
  DEFAULT_ROLE = DCM_PLANNER
  DEFAULT_SECONDARY_ROLES = ()
  COMMENT = 'GitHub Actions plan jobs, as Azure managed identity <% plan_subject %>.';
GRANT ROLE DCM_PLANNER TO USER SVC_DCM_PLAN;

CREATE USER IF NOT EXISTS SVC_DCM_DEPLOY
  TYPE = SERVICE
  WORKLOAD_IDENTITY = (TYPE = AZURE ISSUER = '<% issuer %>' SUBJECT = '<% deploy_subject %>')
  DEFAULT_ROLE = DCM_ADMIN
  DEFAULT_SECONDARY_ROLES = ()
  COMMENT = 'GitHub Actions deploy jobs, as Azure managed identity <% deploy_subject %>.';
GRANT ROLE DCM_ADMIN TO USER SVC_DCM_DEPLOY;

SHOW GRANTS TO ROLE DCM_ADMIN;
SHOW GRANTS TO ROLE DCM_PLANNER;
