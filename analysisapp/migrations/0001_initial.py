from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name="ScanRecord",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("session_key", models.CharField(db_index=True, max_length=64)),
                ("normalized_url", models.CharField(max_length=2048)),
                ("domain", models.CharField(db_index=True, max_length=255)),
                ("scheme", models.CharField(max_length=10)),
                ("ml_probability", models.IntegerField()),
                ("ml_model", models.CharField(max_length=64)),
                ("connection_status", models.CharField(max_length=32)),
                ("ssl_status", models.CharField(max_length=32)),
                ("verdict", models.CharField(max_length=64)),
                ("verdict_code", models.CharField(db_index=True, max_length=24)),
                ("report_json", models.TextField()),
                ("is_demo", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
            ],
            options={"ordering": ["-created_at"]},
        ),
    ]
