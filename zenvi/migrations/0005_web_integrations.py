from django.core.validators import RegexValidator, URLValidator
from django.db import migrations, models
from django.db.models import deletion


class Migration(migrations.Migration):
    dependencies = [("zenvi", "0003_loginbranding_oktaidentity")]

    operations = [
        migrations.AlterModelOptions(
            name="connection",
            options={"verbose_name": "conexão", "verbose_name_plural": "conexões"},
        ),
        migrations.AlterField(
            model_name="connection",
            name="secret_name",
            field=models.CharField(
                blank=True, max_length=64,
                validators=[RegexValidator(r"^[A-Z][A-Z0-9_]*$")],
                verbose_name="Prefixo legado das variáveis de ambiente",
            ),
        ),
        migrations.CreateModel(
            name="ConnectionCredential",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("encrypted_values", models.TextField(editable=False)),
                ("connection", models.OneToOneField(
                    on_delete=deletion.CASCADE, related_name="web_credentials", to="zenvi.connection",
                )),
            ],
        ),
        migrations.CreateModel(
            name="IntegrationOrigin",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("kind", models.CharField(
                    choices=[("gitlab", "GitLab"), ("artifact", "Armazenamento de artefatos")],
                    max_length=10, verbose_name="Uso",
                )),
                ("url", models.URLField(
                    max_length=255, validators=[URLValidator(schemes=["https"])], verbose_name="Origem HTTPS",
                )),
            ],
            options={
                "verbose_name": "origem autorizada de integração",
                "verbose_name_plural": "origens autorizadas de integração",
                "constraints": [models.UniqueConstraint(
                    fields=("kind", "url"), name="zenvi_unique_integration_origin",
                )],
            },
        ),
    ]
