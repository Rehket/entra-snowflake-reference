-- Databases and schemas from manifest.yml `databases`, each schema with its access roles.
{% for db in databases %}
define database {{ db.name }}
    comment = '{{ db.comment }}';

{% for schema in db.schemas %}
define schema {{ db.name }}.{{ schema.name }} with managed access
    comment = '{{ schema.comment }}';
{{ schema_access_roles(db.name, schema.name) }}
{% endfor %}
{% endfor %}
