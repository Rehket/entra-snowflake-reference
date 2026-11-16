-- Functional roles from manifest.yml `roles`: each gets the access roles of the schemas it
-- reads or writes, USAGE on their databases, and is granted to `role_parent` and `granted_to`.
{% for role in roles %}
define role {{ role.name }}
    comment = '{{ role.comment }}';
grant role {{ role.name }} to role {{ role_parent }};
{% for parent in role.granted_to %}
grant role {{ role.name }} to role {{ parent }};
{% endfor %}

{# USAGE on each database once, however many of its schemas the role uses. #}
{% set ns = namespace(databases=[]) %}
{% for target in role.read + role.write %}
{% set db = target.split('.')[0] %}
{% if db not in ns.databases %}{% set ns.databases = ns.databases + [db] %}{% endif %}
{% endfor %}
{% for db in ns.databases %}
grant usage on database {{ db }} to role {{ role.name }};
{% endfor %}

{% for target in role.read %}
grant database role {{ target }}_READ to role {{ role.name }};
{% endfor %}
{% for target in role.write %}
grant database role {{ target }}_WRITE to role {{ role.name }};
{% endfor %}
{% endfor %}
