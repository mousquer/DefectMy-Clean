from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("zenvi", "0010_repository_inventory_lifecycle"),
    ]

    operations = [
        migrations.AlterField(
            model_name="connection",
            name="sync_state",
            field=models.CharField(
                blank=True, default="", editable=False, max_length=10,
                choices=[
                    ("", "Nunca sincronizada"),
                    ("queued", "Na fila"),
                    ("running", "Sincronizando"),
                    ("stopping", "Parando…"),
                    ("cancelled", "Cancelada"),
                    ("success", "Concluída"),
                    ("failed", "Falhou"),
                ],
            ),
        ),
    ]
