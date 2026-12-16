from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("zenvi", "0015_gitlab_batch_progress"),
    ]

    operations = [
        migrations.AddField(
            model_name="squad",
            name="business_unit",
            field=models.CharField(blank=True, max_length=120, verbose_name="Unidade de negócio (BU)"),
        ),
        migrations.AddField(
            model_name="repositoryalert",
            name="location",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
