from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("sessions", "0002_session_generation"),
    ]

    operations = [
        migrations.CreateModel(
            name="RetiredSession",
            fields=[
                (
                    "session_key",
                    models.CharField(
                        max_length=40, serialize=False, verbose_name="session key",
                        primary_key=True,
                    ),
                ),
                (
                    "generation",
                    models.PositiveIntegerField(default=0, verbose_name="generation"),
                ),
                (
                    "replaced_by",
                    models.CharField(blank=True, max_length=40, verbose_name="replaced by"),
                ),
                (
                    "rotation_token",
                    models.CharField(
                        blank=True, db_index=True, max_length=64,
                        verbose_name="rotation token",
                    ),
                ),
                (
                    "expire_date",
                    models.DateTimeField(db_index=True, verbose_name="expire date"),
                ),
            ],
            options={
                "verbose_name": "retired session",
                "verbose_name_plural": "retired sessions",
                "db_table": "django_session_retired",
            },
        ),
    ]
