-- ===========================================================================================
-- Users for External OAuth. REFERENCE ONLY: deploy.py does not run this file.
--
-- External OAuth never creates users. Each person who signs in through Entra needs an existing
-- Snowflake user whose mapping attribute equals their Entra UPN (the token's `upn` claim):
--   mapping_attribute = LOGIN_NAME     -> LOGIN_NAME = '<upn>'
--   mapping_attribute = EMAIL_ADDRESS  -> EMAIL      = '<upn>'
-- SCIM provisioning from Entra (SCIM_CLIENT = 'AZURE') sets LOGIN_NAME to the UPN
-- automatically and is the usual way to keep this in sync. Without SCIM, use the statements
-- below. If a user's UPN changes in Entra, their mapping breaks until this is updated.
--
-- "Their own roles": the session's primary role is the user's DEFAULT_ROLE (the token scope
-- is session:role-any). DEFAULT_SECONDARY_ROLES = ('ALL') additionally activates every other
-- role granted to the user. ACCOUNTADMIN, SECURITYADMIN and ORGADMIN cannot be the primary
-- role through the integration (default blocked list). Check what a real session gets with:
--   select current_role(), current_secondary_roles();
-- ===========================================================================================

USE ROLE USERADMIN;

-- New user, mapped by LOGIN_NAME:
-- CREATE USER IF NOT EXISTS JANE_DOE
--   LOGIN_NAME = 'jane.doe@contoso.com'          -- exactly the Entra UPN
--   EMAIL = 'jane.doe@contoso.com'
--   DISPLAY_NAME = 'Jane Doe'
--   TYPE = PERSON
--   DEFAULT_ROLE = ANALYST
--   DEFAULT_SECONDARY_ROLES = ('ALL');
-- GRANT ROLE ANALYST TO USER JANE_DOE;

-- Existing user, mapped by LOGIN_NAME (this changes the name they type at the Snowflake login
-- page, so coordinate with them first):
-- ALTER USER JANE_DOE SET LOGIN_NAME = 'jane.doe@contoso.com';

-- Existing user, mapped by EMAIL_ADDRESS (no change to how they sign in today):
-- ALTER USER JANE_DOE SET EMAIL = 'jane.doe@contoso.com';

-- Guest (B2B) users' UPN looks like:  jane_partner.com#EXT#@contoso.onmicrosoft.com
-- and the mapping attribute must equal that exact string.
