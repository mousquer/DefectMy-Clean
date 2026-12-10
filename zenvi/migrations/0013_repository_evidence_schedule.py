from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("zenvi", "0012_technology_cve_tenable"),
    ]

    operations = [
        migrations.AddField(
            model_name="asset",
            name="evidence_attempted_at",
            field=models.DateTimeField(blank=True, editable=False, null=True),
        ),
    ]
