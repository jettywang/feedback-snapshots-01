from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("sessions", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="session",
            name="generation",
            field=models.PositiveIntegerField(default=0, verbose_name="generation"),
        ),
        migrations.AddField(
            model_name="session",
            name="valid_until",
            field=models.DateTimeField(
                blank=True, db_index=True, null=True, verbose_name="valid until"
            ),
        ),
    ]
