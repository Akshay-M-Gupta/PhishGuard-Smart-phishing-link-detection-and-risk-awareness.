import os
from django.core.management import call_command
from django.core.wsgi import get_wsgi_application
from django.db import connection

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
application = get_wsgi_application()

# Ensure SQLite / DB migrations are present on platforms whose dashboard startCommand omits `migrate`
try:
    existing_tables = set(connection.introspection.table_names())
    if "analysisapp_scanrecord" not in existing_tables or "django_session" not in existing_tables:
        call_command("migrate", interactive=False, verbosity=0)
except Exception:
    pass
