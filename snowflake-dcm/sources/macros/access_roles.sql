-- Access roles for one schema, as database roles (they live in, and are dropped with, the
-- database).
--
-- Grants cover existing objects (ON ALL) and objects created later (ON FUTURE). Snowflake now
-- recommends inherited grants instead, but (tested 2026-11-16) they need the account parameter
-- FEATURE_RBAC_INHERITED_GRANTS = ENABLED, plus MANAGE GRANTS on the schema, which owning it
-- doesn't give and the project can't grant itself; and DCM plans omitted them from the
-- changeset, so reviewers wouldn't see them. DCM's docs say future grants will be deprecated.
--
-- Future grants in a schema need MANAGE GRANTS on the account, unless the schema is
-- managed access, where the schema owner (DCM_ADMIN) may grant them. Schemas are therefore
-- defined WITH MANAGED ACCESS (sources/definitions/databases.sql), which also means only
-- DCM_ADMIN can grant on their objects: a table's creator can't share it on the side.
{% macro schema_access_roles(db, schema) %}
define database role {{ db }}.{{ schema }}_READ
    comment = 'Read {{ db }}.{{ schema }}';
define database role {{ db }}.{{ schema }}_WRITE
    comment = 'Read and write {{ db }}.{{ schema }}';

grant usage on schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_READ;
{% for kind in ['tables', 'views'] %}
grant select on all {{ kind }} in schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_READ;
grant select on future {{ kind }} in schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_READ;
{% endfor %}

grant database role {{ db }}.{{ schema }}_READ to database role {{ db }}.{{ schema }}_WRITE;
grant create table, create view on schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_WRITE;
grant insert, update, delete, truncate on all tables in schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_WRITE;
grant insert, update, delete, truncate on future tables in schema {{ db }}.{{ schema }} to database role {{ db }}.{{ schema }}_WRITE;
{% endmacro %}
