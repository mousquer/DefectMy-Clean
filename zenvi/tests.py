import json
import os
import re
from datetime import timedelta
from io import BytesIO
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
from zipfile import ZipFile
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from openpyxl import Workbook, load_workbook
from PIL import Image

from dojo.models import Development_Environment, Engagement, Finding, Product, Product_Type, Test, Test_Import, Test_Type

from dojo.vulnerability.queries import finding_vulnerability_id_strings

from .access import PREVIEW_SESSION_KEY
from .alert_models import ActionPlan, AlertDelivery, AlertRule
from .alerts import run_alerts
from .code_search import archive_matches
from .identity_models import LoginBranding, OktaIdentity
from .integration_credentials import write_credentials
from .integration_sync import sync_selected
from .models import Asset, Connection, ConnectionCredential, IntegrationOrigin, Membership, Reference, ScanFeed, Squad
from .okta import SESSION_IDENTITY_KEY
from .openasm import OpenASM
from .provisioning import resolve_okta_identity
from .providers import GitLab, IntegrationError, Tenable, secret, validate_connection_options
from .sync import import_report, normalize_was, sync_cloud_security, sync_github, sync_gitlab, sync_openasm, update_repository
from .sync_control import check_cancellation
from .tasks import send_sla_alerts, synchronize_connections


@override_settings(SECRET_KEY="defectzenvi-development-test-key")
class DashboardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.manager = users.create_user("gerente")
        cls.admin = users.create_user("admin-zenvi")
        cls.sre = users.create_user("sre")
        cls.lead = users.create_user("lider")
        cls.dev = users.create_user("dev")
        cls.owner = users.create_superuser("dono", "dono@example.test")
        cls.unassigned = users.create_user("sem-perfil", is_staff=True)
        cls.group_a = Squad.objects.create(name="Squad A")
        cls.group_b = Squad.objects.create(name="Squad B")
        for user, role in (
            (cls.manager, Membership.Role.MANAGER), (cls.admin, Membership.Role.ADMIN),
            (cls.sre, Membership.Role.SRE), (cls.lead, Membership.Role.LEAD),
        ):
            Membership.objects.create(user=user, role=role)
        cls.lead.membership.squads.add(cls.group_a)
        Membership.objects.create(user=cls.dev, role=Membership.Role.DEV, gitlab_group_prefixes="principal:org/equipe")
        asset_type = Product_Type.objects.create(name="Teste Zenvi")
        connection = Connection.objects.create(name="principal", provider="gitlab", secret_name="TESTE")
        other = Connection.objects.create(name="outra", provider="gitlab", secret_name="OUTRA")
        environment, _ = Development_Environment.objects.get_or_create(name="Development")
        parser, _ = Test_Type.objects.get_or_create(name="GitLab Dependency Scanning Report")
        specifications = [
            ("A", cls.group_a, connection, "org/equipe/a", "requirements.txt"),
            ("B", cls.group_b, connection, "org/equipe-extra/b", "config.yaml"),
            ("C", cls.group_b, other, "org/equipe/c", "main.py"),
        ]
        for label, squad, host, path, filename in specifications:
            product = Product.objects.create(name=f"Produto {label}", prod_type=asset_type, description="Teste Zenvi.")
            asset = Asset.objects.create(
                product=product, squad=squad, connection=host, gitlab_path=path,
                languages={"Python": 100}, environments="produção",
            )
            today = timezone.localdate()
            engagement = Engagement.objects.create(
                product=product, name="Teste", target_start=today, target_end=today,
            )
            test = Test.objects.create(
                engagement=engagement, test_type=parser, environment=environment,
                target_start=timezone.now(), target_end=timezone.now(),
            )
            finding = Finding.objects.create(
                test=test, reporter_id=cls.owner.pk, title=f"Achado privado {label}",
                description="Evidência de teste", severity="Critical", cve="CVE-2025-12345", file_path=filename,
            )
            setattr(cls, f"asset_{label.lower()}", asset)
            setattr(cls, f"finding_{label.lower()}", finding)

    def test_host_page_and_status_are_super_admin_only(self):
        page = reverse("zenvi:host")
        status = reverse("zenvi:host_status")
        for user in (self.dev, self.sre, self.admin):
            self.client.force_login(user)
            self.assertEqual(self.client.get(page).status_code, 403)
            self.assertEqual(self.client.get(status).status_code, 403)
        self.client.force_login(self.owner)
        self.assertContains(self.client.get(page), "Disco da instalação")
        with patch("zenvi.host_views.snapshot", return_value={"cpu": 12.5}) as sample:
            reply = self.client.get(status)
        sample.assert_called_once()
        self.assertEqual(reply.json(), {"cpu": 12.5})
        self.assertIn("no-store", reply["Cache-Control"])
        self.assertEqual(self.client.post(status).status_code, 405)
        session = self.client.session
        session[PREVIEW_SESSION_KEY] = self.admin.membership.pk
        session.save()
        self.assertEqual(self.client.get(page).status_code, 403)
        self.assertEqual(self.client.get(status).status_code, 403)

    def test_access_by_squad_group_and_connection(self):
        for user in (self.lead, self.dev):
            self.client.force_login(user)
            page = self.client.get(reverse("zenvi:dashboard"), {"cve": "CVE-2025-12345", "language": "Python"})
            self.assertContains(page, self.finding_a.title)
            self.assertNotContains(page, self.finding_b.title)
            self.assertNotContains(page, self.finding_c.title)
            self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_b.pk])).status_code, 404)
            self.assertEqual(self.client.get(reverse("view_finding", args=[self.finding_b.pk])).status_code, 403)
            self.assertEqual(self.client.get("/api/v2/findings/").status_code, 403)

    def test_manager_is_aggregate_only(self):
        self.client.force_login(self.manager)
        page = self.client.get(reverse("zenvi:dashboard"))
        self.assertContains(page, "Painel executivo")
        self.assertNotContains(page, self.finding_a.title)
        self.assertContains(page, "Squad A")
        self.assertEqual(self.client.get(reverse("zenvi:inventory")).status_code, 403)
        self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_a.pk])).status_code, 403)
        response = self.client.get(reverse("zenvi:export"))
        workbook = load_workbook(BytesIO(response.content), read_only=True)
        self.assertEqual(workbook.sheetnames, ["Resumo", "Squads"])
        workbook.close()

    def test_sre_sees_yaml_but_no_application_only_reports(self):
        self.client.force_login(self.sre)
        page = self.client.get(reverse("zenvi:dashboard"))
        self.assertContains(page, self.finding_b.title)
        self.assertNotContains(page, self.finding_a.title)
        self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_a.pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("zenvi:inventory")).status_code, 403)

    def test_admin_configures_apis_and_super_admin_controls_access(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("zenvi:dashboard")), self.finding_c.title)
        self.assertEqual(self.client.get(reverse("zenvi_admin:zenvi_connection_add")).status_code, 200)
        self.assertEqual(self.client.get(reverse("zenvi_admin:zenvi_membership_add")).status_code, 403)
        self.client.force_login(self.owner)
        self.assertEqual(self.client.get(reverse("zenvi_admin:zenvi_membership_add")).status_code, 200)
        self.client.force_login(self.unassigned)
        self.assertEqual(self.client.get(reverse("zenvi:dashboard")).status_code, 403)

    def test_canonical_path_preserves_legacy_links_and_query(self):
        self.client.force_login(self.owner)
        self.assertEqual(reverse("zenvi:dashboard"), settings.LOGIN_REDIRECT_URL)
        response = self.client.get("/zenvi/repositorios/?grupo=teste")
        self.assertEqual(response.status_code, 308)
        self.assertEqual(response["Location"], f"{reverse('zenvi:inventory')}?grupo=teste")

    def test_view_as_uses_real_scope_and_preserves_the_owner_session(self):
        start = reverse("zenvi:view_as")
        stop = reverse("zenvi:view_as_stop")
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(start, {"profile": self.lead.membership.pk}).status_code, 403)
        self.client.force_login(self.owner)
        for user, visible, hidden in (
            (self.lead, self.finding_a, self.finding_b),
            (self.dev, self.finding_a, self.finding_c),
            (self.sre, self.finding_b, self.finding_a),
        ):
            self.assertRedirects(self.client.post(start, {"profile": user.membership.pk}), reverse("zenvi:dashboard"))
            self.assertEqual(self.client.session["_auth_user_id"], str(self.owner.pk))
            page = self.client.get(reverse("zenvi:dashboard"))
            self.assertContains(page, visible.title)
            self.assertNotContains(page, hidden.title)
            self.assertContains(page, "Visualizando como")
            self.assertEqual(self.client.get(reverse("zenvi:finding", args=[hidden.pk])).status_code, 404)
            self.assertEqual(self.client.get("/api/v2/findings/").status_code, 403)
            self.assertEqual(self.client.post(reverse("zenvi:save"), {"name": "Prévia"}).status_code, 403)

        self.assertEqual(self.client.post(start, {"profile": self.manager.membership.pk}).status_code, 302)
        page = self.client.get(reverse("zenvi:dashboard"))
        self.assertContains(page, "Painel executivo")
        self.assertNotContains(page, reverse("zenvi:inventory"))
        self.assertEqual(self.client.get(reverse("zenvi:inventory")).status_code, 403)

        self.assertEqual(self.client.post(start, {"profile": self.admin.membership.pk}).status_code, 302)
        admin_page = self.client.get(reverse("zenvi_admin:index"))
        self.assertContains(admin_page, "Voltar ao Super Admin")
        self.assertEqual(self.client.get(reverse("zenvi_admin:zenvi_membership_add")).status_code, 403)
        self.assertEqual(self.client.post(reverse("zenvi_admin:zenvi_connection_add"), {}).status_code, 403)
        self.assertEqual(self.client.post(stop).status_code, 302)
        self.assertNotIn(PREVIEW_SESSION_KEY, self.client.session)
        self.assertEqual(self.client.get(reverse("zenvi_admin:zenvi_membership_add")).status_code, 200)

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_web_credentials_are_encrypted_and_never_rendered(self):
        self.client.force_login(self.admin)
        options = {"groups": ["org/equipe"]}
        credential = "segredo-sintetico-para-verificacao"
        add = reverse("zenvi_admin:zenvi_connection_add")
        response = self.client.post(add, {
            "name": "gitlab-poc", "provider": "gitlab", "enabled": "on",
            "options": json.dumps(options), "credential_token": credential, "secret_name": "IGNORADO",
        })
        self.assertEqual(response.status_code, 302)
        connection = Connection.objects.get(name="gitlab-poc")
        stored = ConnectionCredential.objects.get(connection=connection)
        self.assertEqual(connection.secret_name, "")
        self.assertTrue(stored.encrypted_values.startswith("AES.2:"))
        self.assertNotIn(credential, stored.encrypted_values)
        self.assertEqual(GitLab(connection).headers["PRIVATE-TOKEN"], credential)

        url = reverse("zenvi_admin:zenvi_connection_change", args=[connection.pk])
        self.assertNotContains(self.client.get(url), credential)
        self.assertEqual(self.client.post(url, {
            "name": "gitlab-poc", "enabled": "on", "options": json.dumps(options), "provider": "movidesk",
        }).status_code, 302)
        connection.refresh_from_db()
        self.assertEqual(connection.provider, "gitlab")
        self.assertEqual(secret(connection, "TOKEN"), credential)
        self.assertEqual(self.client.post(url, {
            "name": "gitlab-poc", "enabled": "on", "options": json.dumps(options), "clear_credentials": "on",
        }).status_code, 302)
        self.assertFalse(ConnectionCredential.objects.filter(connection=connection).exists())
        self.client.force_login(self.dev)
        self.assertEqual(self.client.get(url).status_code, 403)

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_trusted_origins_and_sync_actions_have_separate_permissions(self):
        add_origin = reverse("zenvi_admin:zenvi_integrationorigin_add")
        host = "https://gitlab.example.test"
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(add_origin, {"kind": "gitlab", "url": host}).status_code, 403)
        self.client.force_login(self.owner)
        self.assertEqual(self.client.post(add_origin, {"kind": "gitlab", "url": host}).status_code, 302)
        self.assertTrue(IntegrationOrigin.objects.filter(url=host, kind="gitlab").exists())

        self.client.force_login(self.admin)
        add_connection = reverse("zenvi_admin:zenvi_connection_add")
        self.assertEqual(self.client.post(add_connection, {
            "name": "gitlab-corporativo", "provider": "gitlab", "enabled": "on",
            "credential_token": "sintetico-corporativo",
            "options": json.dumps({"base_url": host, "groups": ["org/equipe"]}),
        }).status_code, 302)
        connection = Connection.objects.get(name="gitlab-corporativo")
        self.assertEqual(GitLab(connection).base, host)
        change = reverse("zenvi_admin:zenvi_connection_change", args=[connection.pk])
        rejected = self.client.post(change, {
            "name": connection.name, "enabled": "on",
            "options": json.dumps({"base_url": "https://gitlab.com", "groups": ["org/equipe"]}),
        })
        self.assertContains(rejected, "Crie outra conexão")
        list_url = reverse("zenvi_admin:zenvi_connection_changelist")
        with patch.object(synchronize_connections.app, "send_task") as queue:
            self.assertEqual(self.client.post(list_url, {
                "action": "queue_sync", "_selected_action": [connection.pk],
            }).status_code, 302)
        self.assertEqual(queue.call_args.args[1], (self.admin.pk, [connection.pk]))

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_guided_connection_masks_secrets_preserves_identifiers_and_enforces_roles(self):
        self.client.force_login(self.admin)
        catalog = reverse("zenvi:connections")
        self.assertContains(self.client.get(catalog), "OpenASM")
        add = reverse("zenvi:connection_add", args=["vanta"])
        value = "synthetic-vanta-secret-21875"
        form = {"name": "meu-vanta", "enabled": "on", "credential_id": "minha-conta", "credential_secret": value}
        self.assertEqual(self.client.post(add, form).status_code, 302)
        connection = Connection.objects.get(name="meu-vanta")
        edit = reverse("zenvi:connection_edit", args=[connection.pk])
        page = self.client.get(edit)
        self.assertContains(page, "•••••21875")
        self.assertContains(page, "minha-conta")
        self.assertNotContains(page, value)
        self.assertIn("no-store", page.headers["Cache-Control"])
        self.assertNotContains(self.client.post(add, form), value)
        self.assertEqual(self.client.post(edit, {**form, "credential_secret": ""}).status_code, 302)
        self.assertEqual(secret(Connection.objects.get(pk=connection.pk), "CLIENT_SECRET"), value)

        self.client.force_login(self.owner)
        self.client.post(reverse("zenvi:view_as"), {"profile": self.admin.membership.pk})
        self.assertContains(self.client.get(edit), '<fieldset class="connection-fields" disabled>', html=False)
        sync = reverse("zenvi:connection_sync", args=[connection.pk])
        self.assertEqual(self.client.post(sync).status_code, 403)
        self.client.post(reverse("zenvi:view_as_stop"))
        for user in (self.manager, self.sre, self.lead, self.dev):
            self.client.force_login(user)
            self.assertEqual(self.client.get(edit).status_code, 403)
            self.assertEqual(self.client.get(catalog).status_code, 403)

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_guided_gitlab_and_openasm_forms_capture_only_provider_fields(self):
        self.client.force_login(self.admin)
        add = reverse("zenvi:connection_add", args=["gitlab"])
        data = {"name": "gitlab-form", "enabled": "on", "base_url": "https://gitlab.com",
                "groups": "org/equipe", "projects": "org/equipe/subgrupo/repositorio\r\n org/equipe/outro "}
        response = self.client.post(add, data)
        self.assertEqual(response.context["form"].errors.as_data()["credential_token"][0].code, "required")
        response = self.client.post(add, {**data, "credential_token": "synthetic-gitlab-token"})
        self.assertEqual(response.status_code, 302)
        saved = Connection.objects.get(name="gitlab-form")
        edit_url = reverse("zenvi:connection_edit", args=[saved.pk])
        sca_fields = {"sca_job": "dependency-scanning", "sca_artifact": "reports/deps.json"}
        security = {"sast_job": "code-sast", "sast_artifact": "gl-sast-report.json",
                    "secret_job": "secret_detection", "secret_artifact": "gl-secret-detection-report.json",
                    "security_gate_job": "SecurityGate"}
        self.assertContains(self.client.post(edit_url, {**data, "sca_job": sca_fields["sca_job"]}), "Preencha o job")
        self.assertEqual(self.client.post(edit_url, {**data, **sca_fields, **security}).status_code, 302)
        saved.refresh_from_db()
        self.assertEqual(saved.options["reports"][:1], [{
            "name": "gitlab-sca", "job": "dependency-scanning", "path": "reports/deps.json",
            "parser": "GitLab Dependency Scanning Report", "category": "sca",
        }])
        self.assertEqual(saved.options["security_gate_job"], "SecurityGate")
        self.assertEqual([item["parser"] for item in saved.options["reports"][1:]],
                         ["GitLab SAST Report", "GitLab Secret Detection Report"])
        self.assertContains(self.client.get(edit_url), "reports/deps.json")
        self.assertEqual(saved.options["groups"], ["org/equipe"])
        self.assertEqual(saved.options["projects"], ["org/equipe/subgrupo/repositorio", "org/equipe/outro"])
        asm = reverse("zenvi:connection_add", args=["openasm"])
        data = {"name": "workspace", "enabled": "on", "base_url": "https://asm.example.test",
                "credential_token": "synthetic-asm-key", "authorize_origin": "on"}
        self.assertContains(self.client.post(asm, data), "O Super Admin precisa autorizar")
        self.client.force_login(self.owner)
        self.assertEqual(self.client.post(asm, data).status_code, 302)
        self.assertTrue(IntegrationOrigin.objects.filter(kind="openasm", url=data["base_url"]).exists())

    def test_github_sync_registers_metadata_and_uses_existing_inventory_roles(self):
        connection = Connection.objects.create(
            name="github-form", provider="github", secret_name="GITHUB_TEST", options={"repositories": ["org/sample"]},
        )
        payloads = [
            {"id": 550, "full_name": "org/sample", "default_branch": "main", "owner": {"login": "org"}},
            [{"sha": "sample-commit", "commit": {"committer": {"date": "2026-11-01T15:00:00Z"}}}],
            [{"updated_at": "2026-11-02T15:00:00Z"}],
            {"Python": 123},
        ]
        with patch.dict(os.environ, {"GITHUB_TEST_TOKEN": "synthetic-gh"}):
            with patch("zenvi.providers.GitHub.json", side_effect=[(p, {}) for p in payloads]) as fetch:
                self.assertEqual(list(sync_github(connection)), [])
                self.assertEqual(fetch.call_args_list[0].args, ("/repos/org/sample",))
        asset = Asset.objects.get(connection=connection, github_id=550)
        self.assertEqual(asset.repository_path, "org/sample")
        self.assertEqual(asset.commit_sha, "sample-commit")
        self.assertEqual(asset.owners, ["org"])
        self.client.force_login(self.dev)
        inventory = self.client.get(reverse("zenvi:inventory"), {"q": "org/sample", "view": "list"})
        self.assertEqual(list(inventory.context["page"]), [])
        self.dev.membership.assets.add(asset)
        self.assertContains(self.client.get(reverse("zenvi:inventory"), {"q": "org/sample"}), "org/sample")

    def test_openasm_imports_existing_findings_reuses_feed_and_removes_url_credentials(self):
        connection = Connection.objects.create(
            name="openasm-test", provider="openasm", options={"base_url": "https://asm.example.test"},
            secret_name="ASM_TEST",
        )
        IntegrationOrigin.objects.create(kind="openasm", url=connection.options["base_url"])
        report = {"id": "e67453d3-0224-4bca-80f9-9ef3c4e89ba4", "name": "Achado externo de teste",
                  "severity": "high", "cve": ["CVE-2025-11224"], "firstDetected": "2026-11-01T17:00:00Z",
                  "affectedUrl": "https://application.example.test/status?secret=synthetic-parameter"}
        with patch.dict(os.environ, {"ASM_TEST_API_KEY": "synthetic-asm"}):
            with patch("zenvi.openasm.OpenASM.query_pages", return_value=[report]) as read:
                self.assertEqual(sync_openasm(connection, self.owner), [])
                connection.name = "workspace-renomeado"
                connection.save(update_fields=["name"])
                self.assertEqual(sync_openasm(connection, self.owner), [])
                self.assertEqual(read.call_args.args[0]["from"], "vulnerabilities")
        feed = ScanFeed.objects.get(connection=connection, source=ScanFeed.Source.OPENASM)
        finding = Finding.objects.get(test=feed.test)
        self.assertEqual(finding.severity, "High")
        self.assertIn("CVE-2025-11224", finding_vulnerability_id_strings(finding))
        self.assertNotIn("synthetic-parameter", str(finding.endpoints.all()))

    def test_openasm_mcp_reads_pages_using_only_the_findings_query(self):
        def message(identifier, rows, cursor=None):
            data = {"data": {"findings": {"rows": rows, "nextCursor": cursor}}}
            payload = {"id": identifier, "result": {"content": [{"type": "text", "text": json.dumps(data)}]}}
            return f"event: message\ndata: {json.dumps(payload)}\n\n".encode()

        stream = SimpleNamespace(raw=BytesIO(message(2, [{"id": "first"}], "step2") + message(3, [{"id": "last"}])))
        asm = OpenASM.__new__(OpenASM)
        with patch.object(asm, "_send") as send:
            self.assertEqual(list(asm._findings_pages(None, "/api/mcp/message", "sample", stream, {
                "from": "vulnerabilities",
            })), [{"id": "first"}, {"id": "last"}])
        payloads = [call.args[-1] for call in send.call_args_list]
        self.assertEqual([entry["name"] for entry in payloads], ["query_attack_surface", "query_attack_surface"])
        self.assertEqual(payloads[-1]["arguments"]["queries"]["findings"]["cursor"], "step2")

    def test_guided_artifact_source_only_accepts_a_repository_from_that_connection(self):
        self.asset_a.gitlab_id = 100
        self.asset_a.save(update_fields=["gitlab_id"])
        self.asset_c.gitlab_id = 200
        self.asset_c.save(update_fields=["gitlab_id"])
        self.client.force_login(self.admin)
        route = reverse("zenvi:connection_source", args=[self.asset_a.connection_id, "gitlab"])
        data = {
            "name": "relatorio-sca", "category": "sca", "scan_type": "GitLab Dependency Scanning Report",
            "external_id": "dependency-scanning", "artifact_path": "gl-dependency-scanning-report.json",
        }
        attempted = self.client.post(route, {**data, "asset": self.asset_c.pk})
        self.assertEqual(attempted.context["form"].errors.as_data()["asset"][0].code, "invalid_choice")
        self.assertEqual(self.client.post(route, {**data, "asset": self.asset_a.pk}).status_code, 302)
        source = ScanFeed.objects.get(name="relatorio-sca")
        self.assertEqual(source.asset_id, self.asset_a.pk)
        self.assertEqual(source.source, ScanFeed.Source.GITLAB)

    def test_sync_button_accepts_defectdojo_celery_context(self):
        self.client.force_login(self.admin)
        connection = self.asset_a.connection
        url = reverse("zenvi:connection_sync", args=[connection.pk])

        with patch.object(synchronize_connections.app, "send_task") as send_task:
            response = self.client.post(url)
        self.assertRedirects(response, reverse("zenvi:connection_edit", args=[connection.pk]), fetch_redirect_response=False)
        task_name, args, kwargs = send_task.call_args.args
        self.assertEqual(task_name, synchronize_connections.name)
        self.assertEqual(args, (self.admin.pk, [connection.pk]))
        self.assertIn("async_user_id", kwargs)
        self.assertIn("job_token", kwargs)

    def test_sync_status_and_duplicate_requests_share_one_queue_job(self):
        self.client.force_login(self.admin)
        connection = self.asset_a.connection
        connection.options = {"projects": [self.asset_a.gitlab_path]}
        connection.save(update_fields=["options"])
        url = reverse("zenvi:connection_sync", args=[connection.pk])
        status = reverse("zenvi:connection_status")

        with patch.object(synchronize_connections.app, "send_task") as queue:
            self.client.post(url, {"from_list": "1"})
            response = self.client.post(url, {"from_list": "1"})
            self.assertRedirects(response, reverse("zenvi:connections"), fetch_redirect_response=False)
            self.assertEqual(queue.call_count, 1)

        connection.refresh_from_db()
        self.assertEqual(self.client.get(status).json()["connections"][str(connection.pk)]["state"], "queued")
        self.assertContains(self.client.get(reverse("zenvi:connections")), "Na fila")

        def import_during_progress(item, user):
            self.assertEqual(item.pk, connection.pk)
            self.assertEqual(Connection.objects.get(pk=connection.pk).sync_state, Connection.SyncState.RUNNING)
            return []

        with patch("zenvi.integration_sync.sync_gitlab", side_effect=import_during_progress):
            sync_selected(self.admin, name=None, ids=[connection.pk], job_token=str(connection.sync_token))

        data = self.client.get(status).json()["connections"][str(connection.pk)]
        self.assertEqual(data["state"], "success")
        self.assertFalse(data["active"])
        self.client.force_login(self.dev)
        self.assertEqual(self.client.get(status).status_code, 403)

    def test_stop_rejects_a_stale_job_and_cancels_only_the_selected_queued_connection(self):
        token = uuid4()
        state = Connection.SyncState
        ids = [self.asset_a.connection_id, self.asset_c.connection_id]
        Connection.objects.filter(pk__in=ids).update(sync_state=state.QUEUED, sync_token=token, sync_state_at=timezone.now())
        connection = self.asset_a.connection
        connection.options = {"projects": [self.asset_a.gitlab_path]}
        connection.save(update_fields=["options"])
        other = self.asset_c.connection
        other.options = {"projects": [self.asset_c.gitlab_path]}
        other.save(update_fields=["options"])

        url = reverse("zenvi:connection_stop", args=[connection.pk])
        self.client.force_login(self.dev)
        self.assertEqual(self.client.post(url, {"sync_token": str(token)}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(url).status_code, 405)
        self.client.post(url, {"sync_token": str(uuid4())})
        connection.refresh_from_db()
        self.assertEqual(connection.sync_state, state.QUEUED)

        response = self.client.post(url, {"sync_token": str(token), "from_list": "1"}, follow=True)
        self.assertContains(response, "Sincronização retirada da fila.")
        connection.refresh_from_db()
        self.assertEqual(connection.sync_state, state.CANCELLED)
        with patch("zenvi.integration_sync.run_sync") as run:
            synchronize_connections(self.admin.pk, [connection.pk], job_token=str(token))
        run.assert_not_called()
        with patch("zenvi.integration_sync.sync_gitlab", return_value=[]) as sync:
            sync_selected(self.admin, name=None, ids=ids, job_token=str(token))
        self.assertEqual([call.args[0].pk for call in sync.call_args_list], [other.pk])

    def test_stop_running_sync_waits_for_a_checkpoint_and_preserves_the_previous_success(self):
        self.client.force_login(self.admin)
        connection = self.asset_a.connection
        connection.options = {"projects": [self.asset_a.gitlab_path]}
        previous = timezone.now() - timedelta(days=1)
        connection.last_success = previous
        connection.save(update_fields=["options", "last_success"])
        stop = reverse("zenvi:connection_stop", args=[connection.pk])
        start = reverse("zenvi:connection_sync", args=[connection.pk])
        status = reverse("zenvi:connection_status")

        def attempt_import(item, user):
            row = self.client.get(status).json()["connections"][str(item.pk)]
            self.assertEqual(row["state"], "running")
            self.assertContains(self.client.get(reverse("zenvi:connections")), "Parar sincronização")
            self.assertEqual(self.client.post(stop, {"sync_token": row["stop_token"]}).status_code, 302)
            pending = self.client.get(status).json()["connections"][str(item.pk)]
            self.assertEqual((pending["state"], pending["active"], pending["stop_token"]), ("stopping", True, ""))
            self.client.post(start)
            check_cancellation()
            self.fail("The next import must not begin after cancellation")

        with patch("zenvi.integration_sync.sync_gitlab", side_effect=attempt_import):
            with patch.object(synchronize_connections.app, "send_task") as queue:
                sync_selected(self.admin, name=None, ids=[connection.pk])
                queue.assert_not_called()

        connection.refresh_from_db()
        self.assertEqual(connection.sync_state, Connection.SyncState.CANCELLED)
        self.assertEqual(connection.last_success, previous)
        self.assertEqual(connection.last_error, "")
        self.assertFalse(self.client.get(status).json()["connections"][str(connection.pk)]["active"])

    def test_cancelled_gitlab_discovery_preserves_repositories_not_yet_visited(self):
        self.client.force_login(self.admin)
        connection = self.asset_a.connection
        connection.options = {"groups": ["org"]}
        connection.save(update_fields=["options"])
        Asset.objects.filter(pk=self.asset_a.pk).update(gitlab_id=11, discoverable=True)
        Asset.objects.filter(pk=self.asset_b.pk).update(gitlab_id=12, discoverable=True)

        def discovery(client, options, failures):
            yield {"id": 11, "path_with_namespace": self.asset_a.gitlab_path, "default_branch": "main"}
            token = Connection.objects.get(pk=connection.pk).sync_token
            self.client.post(reverse("zenvi:connection_stop", args=[connection.pk]), {"sync_token": str(token)})

        with patch("zenvi.sync.GitLab"), patch("zenvi.sync.gitlab_projects", side_effect=discovery):
            sync_selected(self.admin, name=None, ids=[connection.pk])

        connection.refresh_from_db()
        self.asset_a.refresh_from_db()
        self.asset_b.refresh_from_db()
        self.assertEqual(connection.sync_state, Connection.SyncState.CANCELLED)
        self.assertTrue(self.asset_b.discoverable)
        self.assertIsNotNone(self.asset_a.synced_at)

    def test_inventory_uses_a_short_name_count_and_search_action(self):
        self.asset_a.gitlab_id = 773
        self.asset_a.web_url = "https://gitlab.com/org/equipe/a"
        self.asset_a.commit_sha = "current"
        self.asset_a.commit_author = "Autor de teste"
        self.asset_a.save(update_fields=["gitlab_id", "web_url", "commit_sha", "commit_author"])
        self.client.force_login(self.lead)
        url = reverse("zenvi:inventory") + "?view=list"
        response = self.client.get(url)
        self.assertContains(response, 'href="https://gitlab.com/org/equipe/a">a</a>')
        self.assertContains(response, "1 vulnerabilidade aberta em a")
        self.assertContains(response, "Buscar no código em a")
        self.assertContains(response, 'aria-controls="repository-list"')
        self.assertContains(response, reverse("zenvi:repository_ci", args=[self.asset_a.pk]))
        self.assertNotContains(response, reverse("zenvi:alert_asset", args=[self.asset_a.pk]))
        self.assertNotContains(response, "Buscar neste repositório")
        self.assertContains(response, "Autor de teste")
        self.assertContains(response, "Sem relatório SCA")
        ScanFeed.objects.create(
            asset=self.asset_a, name="deps", source=ScanFeed.Source.GITLAB, category=ScanFeed.Category.SCA,
            scan_type="GitLab Dependency Scanning Report",
        )
        self.assertContains(self.client.get(url), "Aguardando relatório")
        Test_Import.objects.create(test=self.finding_a.test, type=Test_Import.IMPORT_TYPE, commit_hash="previous")
        self.assertContains(self.client.get(url), "Relatório de outro commit")
        Finding.objects.filter(pk=self.finding_a.pk).update(active=False)
        response = self.client.get(url)
        self.assertContains(response, 'class="finding-count count-empty"')
        self.assertContains(response, "0 vulnerabilidades abertas em a")

    def test_inventory_tree_groups_nested_paths_and_folds_documentation(self):
        Asset.objects.filter(pk=self.asset_a.pk).update(gitlab_path="org/platform/iac/project-one")
        Asset.objects.filter(pk=self.asset_b.pk).update(gitlab_path="org/platform/iac/DOCUMENTACAO")
        Asset.objects.filter(pk=self.asset_c.pk).update(
            gitlab_path="org/legacy/project-three", legacy_since=timezone.now(),
        )
        url = reverse("zenvi:inventory")
        self.client.force_login(self.owner)
        page = self.client.get(url)
        self.assertContains(page, 'data-group="org/platform/iac"')
        self.assertContains(page, '<details class="repository-folder repository-docs">')
        self.assertContains(page, "project-one")
        self.assertNotContains(page, "project-three")
        self.assertNotContains(self.client.get(url, {"hide_documentation": "on"}), "DOCUMENTACAO")
        legacy = self.client.get(url, {"view": "legacy"})
        self.assertContains(legacy, "project-three")
        self.assertContains(legacy, "Descontinuação observada em")
        self.assertNotContains(legacy, reverse("zenvi:alert_asset", args=[self.asset_c.pk]))
        self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_c.pk])).status_code, 404)
        self.client.force_login(self.lead)
        self.assertNotContains(self.client.get(url), "DOCUMENTACAO")
        self.assertNotContains(self.client.get(url, {"view": "legacy"}), "project-three")

    def test_admin_can_clear_and_restore_only_projects_in_the_selected_connection(self):
        self.client.force_login(self.lead)
        url = reverse("zenvi:organize_inventory")
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.admin)
        scoped_url = f"{url}?connection={self.asset_a.connection_id}"
        self.assertContains(self.client.get(scoped_url), "Aplicar a todos os 2 projetos")
        self.assertEqual(self.client.post(scoped_url, {"action": "exclude", "whole_filter": "on"}).status_code, 302)
        self.asset_a.refresh_from_db()
        self.asset_b.refresh_from_db()
        self.asset_c.refresh_from_db()
        self.assertTrue(self.asset_a.inventory_excluded and self.asset_b.inventory_excluded)
        self.assertFalse(self.asset_c.inventory_excluded)
        self.assertTrue(Finding.objects.filter(pk=self.finding_a.pk).exists())
        self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_a.pk])).status_code, 404)
        restore = f"{scoped_url}&state=excluded"
        self.assertEqual(self.client.post(restore, {"action": "restore", "project": self.asset_a.pk}).status_code, 302)
        self.asset_a.refresh_from_db()
        self.assertFalse(self.asset_a.inventory_excluded)

    def test_admin_assigns_a_gitlab_group_and_its_subgroups_to_one_squad(self):
        Asset.objects.filter(pk=self.asset_a.pk).update(
            gitlab_path="org/atrair/api", gitlab_id=751, squad_automatic=True,
        )
        Asset.objects.filter(pk=self.asset_b.pk).update(
            gitlab_path="org/atrair/platform/worker", squad_automatic=True, legacy_since=timezone.now(),
        )
        Asset.objects.filter(pk=self.asset_c.pk).update(
            gitlab_path="org/atrair-extra/gateway", squad=self.group_a,
        )
        self.client.force_login(self.admin)
        url = reverse("zenvi:organize_inventory")
        scoped_url = f"{url}?gitlab_group=atrair"
        page = self.client.get(scoped_url)
        self.assertEqual({row.pk for row in page.context["page"]}, {self.asset_a.pk, self.asset_b.pk})
        self.assertContains(page, "Aplicar a todos os 2 projetos")
        self.assertContains(page, "Adicionar ao squad")
        self.assertNotContains(page, "org/atrair-extra/gateway</label>")
        self.assertEqual(
            {row.pk for row in self.client.get(url, {"gitlab_group": "org/atrair", "state": "all"}).context["page"]},
            {self.asset_a.pk, self.asset_b.pk},
        )

        action = {"action": "assign_squad", "whole_filter": "on"}
        self.client.post(scoped_url, {**action, "squad_destination": "Inexistente"})
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.squad_id, self.group_a.pk)
        reply = self.client.post(scoped_url, {**action, "squad_destination": self.group_b.name}, follow=True)
        self.assertContains(reply, "2 projeto(s) atribuído(s) ao squad Squad B.")
        for asset in (self.asset_a, self.asset_b):
            asset.refresh_from_db()
            self.assertEqual(asset.squad_id, self.group_b.pk)
            self.assertFalse(asset.squad_automatic)
        self.assertIsNotNone(self.asset_b.legacy_since)
        self.asset_c.refresh_from_db()
        self.assertEqual(self.asset_c.squad_id, self.group_a.pk)

        squad_page = self.client.get(url, {"squad": self.group_b.name, "state": "all"})
        self.assertEqual({row.pk for row in squad_page.context["page"]}, {self.asset_a.pk, self.asset_b.pk})
        self.assertContains(squad_page, 'value="Squad B"')
        result = update_repository(
            self.asset_a.connection, self.asset_a.gitlab_id, {"gitlab_path": self.asset_a.gitlab_path},
            squad_id=self.group_a.pk,
        )
        self.assertEqual(result.squad_id, self.group_b.pk)
        self.assertFalse(result.squad_automatic)

    def test_inventory_filters_sort_and_counts_remain_scoped(self):
        Asset.objects.filter(pk=self.asset_a.pk).update(
            commit_at=timezone.now(), environments="Produção, Stage", languages={"Python": 90, "Shell": 10},
        )
        Asset.objects.filter(pk=self.asset_b.pk).update(
            commit_at=timezone.now() - timedelta(days=9), environments="Stage", languages={"Java": 100},
        )
        url = reverse("zenvi:inventory")
        self.client.force_login(self.owner)
        query = {"order": "commit", "direction": "asc", "environment": "stage"}
        self.assertEqual([row.pk for row in self.client.get(url, query).context["page"]], [self.asset_b.pk, self.asset_a.pk])
        response = self.client.get(url, {**query, "direction": "desc"})
        self.assertEqual([row.pk for row in response.context["page"]], [self.asset_a.pk, self.asset_b.pk])
        self.assertContains(response, 'aria-sort="descending"')
        response = self.client.get(url, {"order": "language", "squad": self.group_a.pk, "language": "Python"})
        row, = response.context["page"]
        self.assertEqual((row.pk, row.open_findings, row.sca_findings), (self.asset_a.pk, 1, 1))
        self.client.force_login(self.lead)
        response = self.client.get(url, {"squad": self.group_b.pk, "view": "list"})
        self.assertEqual(list(response.context["page"]), [])
        self.assertNotContains(response, "Squad B")

    def test_gitlab_ci_page_checks_scope_and_only_queries_after_submit(self):
        self.asset_a.gitlab_id = 81
        self.asset_a.default_branch = "main"
        self.asset_a.save(update_fields=["gitlab_id", "default_branch"])
        url = reverse("zenvi:repository_ci", args=[self.asset_a.pk])
        self.client.force_login(self.lead)
        with patch("zenvi.gitlab_evidence_views.repository_evidence") as load:
            self.assertContains(self.client.get(url), "Evidências do CI")
            load.assert_not_called()
            report = SimpleNamespace(status="Relatório disponível", total=0, first=0, persistent=0, absent=1)
            load.return_value = {"columns": ["SCA", "SAST", "Segredos"], "mr": None, "rows": [{
                "sha": "a" * 40, "pipeline_label": "Aprovada", "gate": "Falhou", "results": [report],
            }]}
            response = self.client.post(url, {"branch": "main", "page": "2"})
            self.assertContains(response, "SecurityGate")
            self.assertContains(response, "Ausentes 1")
            self.assertContains(response, "Falhou")
            load.assert_called_once_with(self.asset_a, "main", None, page=2)
        self.client.force_login(self.sre)
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_squad_roster_and_scope_are_managed_by_the_super_admin(self):
        url = reverse("zenvi:squad_add")
        listing = reverse("zenvi:squads")
        self.client.force_login(self.dev)
        self.assertEqual(self.client.get(listing).status_code, 403)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(listing), "Squad A")
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.owner)
        data = {
            "name": "Plataforma", "tech_lead": self.lead.pk, "product_manager": self.dev.pk,
            "product_owner": self.admin.pk, "coordinator": self.sre.pk, "manager": self.manager.pk,
            "gitlab_connection": self.asset_a.connection_id, "gitlab_group": "org/platform",
            "okta_group": "security-platform",
        }
        self.assertRedirects(self.client.post(url, data), listing)
        squad = Squad.objects.get(name="Plataforma")
        self.assertEqual(squad.tech_lead, self.lead)
        self.assertEqual(squad.product_manager, self.dev)
        self.assertEqual(squad.product_owner, self.admin)
        self.assertEqual(squad.coordinator, self.sre)
        self.assertEqual(squad.manager, self.manager)
        self.assertEqual(self.dev.membership.role, Membership.Role.DEV)
        self.assertContains(self.client.get(listing), "org/platform")
        self.assertContains(self.client.get(listing), "security-platform")
        self.assertContains(self.client.post(url, {**data, "name": "Duplicado"}), "Este grupo")

    def test_okta_group_provisions_a_scoped_developer_without_linking_by_email(self):
        self.group_a.okta_group = "security-team-a"
        self.group_a.save(update_fields=["okta_group"])
        existing = get_user_model().objects.create_user("existing", email="sample@example.test")
        issuer = "https://identity.example.test/oauth2/default"
        claims = {"sub": "member", "email": existing.email, "email_verified": True, "given_name": "Pessoa"}
        self.assertIsNone(resolve_okta_identity(issuer, {**claims, "groups": ["unknown"]}))
        identity = resolve_okta_identity(issuer, {**claims, "groups": ["security-team-a", "unknown"]})
        self.assertNotEqual(identity.user_id, existing.pk)
        self.assertFalse(identity.user.has_usable_password())
        access = identity.user.membership
        self.assertEqual(access.role, Membership.Role.DEV)
        self.assertEqual(list(access.squads.all()), [self.group_a])
        self.assertEqual(resolve_okta_identity(issuer, {**claims, "groups": ["security-team-a"]}), identity)
        self.assertIsNone(resolve_okta_identity(issuer, {**claims, "groups": []}))
        self.assertFalse(access.squads.exists())

    def test_auto_association_uses_the_most_specific_group_and_preserves_manual_assets(self):
        connection = self.asset_a.connection
        connection.options = {"groups": ["org"]}
        for squad, path in ((self.group_a, "org"), (self.group_b, "org/equipe")):
            squad.gitlab_group = path
            squad.gitlab_connection = connection
            squad.save()
        self.asset_a.gitlab_id = 11
        self.asset_a.save(update_fields=["gitlab_id"])
        projects = [
            {"id": 11, "path_with_namespace": self.asset_a.gitlab_path},
            {"id": 22, "path_with_namespace": "org/equipe/novo"},
            {"id": 33, "path_with_namespace": "org/equipe-extra/novo"},
        ]
        with patch("zenvi.sync.GitLab") as adapter:
            adapter.return_value.pages.side_effect = lambda *args, **kwargs: iter(projects)
            adapter.return_value.project_metadata.return_value = {"commit_author": "Autor de teste"}
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
        self.asset_a.refresh_from_db()
        self.assertEqual(self.asset_a.squad, self.group_a)
        self.assertFalse(self.asset_a.squad_automatic)
        nested = Asset.objects.get(connection=connection, gitlab_id=22)
        self.assertEqual(nested.squad, self.group_b)
        self.assertTrue(nested.squad_automatic)
        self.assertEqual(nested.commit_author, "Autor de teste")
        self.assertEqual(Asset.objects.get(connection=connection, gitlab_id=33).squad, self.group_a)

    def test_gitlab_pagination_uses_provider_next_page_even_for_short_responses(self):
        gitlab = GitLab.__new__(GitLab)
        with patch.object(gitlab, "json", side_effect=[
            ([{"id": 1}], {"X-Next-Page": "2"}),
            ([{"id": 2}], {"X-Next-Page": ""}),
        ]) as fetch:
            self.assertEqual(list(gitlab.pages("/api/v4/groups/1/projects")), [{"id": 1}, {"id": 2}])
        self.assertEqual(fetch.call_args.kwargs["params"]["page"], 2)

    def test_gitlab_jobs_can_use_an_earlier_successful_pipeline(self):
        gitlab = GitLab.__new__(GitLab)
        older_job = {"id": 103, "name": "dependency-scanning"}
        with (
            patch.object(gitlab, "json", return_value=([{"id": 30, "status": "failed"}, {"id": 20, "status": "success"}], {})) as pipelines,
            patch.object(gitlab, "pages", side_effect=[[{"id": 210, "name": "build"}], [older_job]]) as jobs,
        ):
            result = gitlab.latest_jobs(SimpleNamespace(gitlab_id=42, default_branch="main"), {"dependency-scanning"})
        self.assertEqual(result, {"dependency-scanning": older_job})
        self.assertEqual(pipelines.call_args.kwargs["params"]["ref"], "main")
        self.assertEqual(jobs.call_args_list[1].args, ("/api/v4/projects/42/pipelines/20/jobs",))

    @override_settings(
        ZENVI_ALERTS_ENABLED=True, ZENVI_SMTP_CONFIGURED=True, ZENVI_ALERT_FROM="alerts@example.test",
    )
    def test_manual_alert_previews_confirms_once_and_records_both_channels(self):
        self.lead.email = "team@example.test"
        self.lead.save(update_fields=["email"])
        self.group_a.alert_owners.add(self.lead)
        chat = Connection.objects.create(name="chat-equipe", provider="googlechat")
        other = Connection.objects.create(name="chat-outro", provider="googlechat")
        AlertRule.objects.create(
            name="Destino da equipe", squad=self.group_a, trigger=AlertRule.Trigger.SLA_DUE, chat_connection=chat,
        )
        AlertRule.objects.create(
            name="Outro destino", squad=self.group_b, trigger=AlertRule.Trigger.SLA_DUE, chat_connection=other,
        )
        self.client.force_login(self.admin)
        url = reverse("zenvi:alert_asset", args=[self.asset_a.pk])
        self.assertContains(self.client.get(reverse("zenvi:inventory")), url)
        form = self.client.get(url)
        self.assertContains(form, chat.name)
        self.assertNotContains(form, other.name)
        data = {"chat": chat.pk, "email": "true", "note": "Texto fora do resumo"}
        self.assertContains(self.client.post(url, {**data, "chat": other.pk, "action": "preview"}), "valid choice")
        with patch("zenvi.tasks.send_manual_alert.delay") as enqueue:
            preview = self.client.post(url, {**data, "action": "preview"})
            self.assertNotContains(preview, "Escolha pelo menos um canal")
            self.assertContains(preview, "team@example.test")
            self.assertContains(preview, "Confirmar envio")
            self.assertContains(preview, "Projeto: a")
            self.assertContains(preview, "Achados em aberto: 1")
            self.assertNotContains(preview, self.finding_a.title)
            self.assertNotContains(preview, "Texto fora do resumo")
            self.assertFalse(AlertDelivery.objects.exists())
            enqueue.assert_not_called()
            confirmed = {
                **data, "action": "confirm", "confirmation": preview.context["preview"]["confirmation"],
            }
            Finding.objects.filter(pk=self.finding_a.pk).update(active=False)
            modified = self.client.post(url, confirmed)
            self.assertContains(modified, "Gere uma nova prévia")
            self.assertFalse(AlertDelivery.objects.exists())
            Finding.objects.filter(pk=self.finding_a.pk).update(active=True)
            edited = self.client.post(url, {**confirmed, "action": "edit"})
            self.assertNotContains(edited, "Confirmar envio")
            with self.captureOnCommitCallbacks(execute=True):
                self.assertRedirects(self.client.post(url, confirmed), reverse("zenvi:alert_rules"))
                self.assertRedirects(self.client.post(url, confirmed), reverse("zenvi:alert_rules"))
            enqueue.assert_called_once()
            args = enqueue.call_args.args
        deliveries = AlertDelivery.objects.filter(event=AlertDelivery.MANUAL, status=AlertDelivery.Status.QUEUED)
        self.assertEqual(deliveries.count(), 2)
        for item in deliveries:
            self.assertEqual(item.requested_by, self.admin)
            self.assertEqual(item.asset, self.asset_a)
            self.assertIsNone(item.finding)
        from .manual_alerts import send_queued_alert

        with patch("zenvi.manual_alerts.send_to_channel", return_value=(AlertDelivery.Status.SENT, "")) as send:
            send_queued_alert(*args)
            send_queued_alert(*args)
        self.assertEqual(send.call_count, 2)
        self.assertEqual({call.args[3] for call in send.call_args_list}, {preview.context["preview"]["message"]})
        saved = AlertDelivery.objects.get(event=AlertDelivery.MANUAL, channel=AlertDelivery.Channel.EMAIL)
        self.assertIsNotNone(saved.sent_at)
        self.assertContains(self.client.get(reverse("zenvi:alert_rules")), "Solicitado por")
        self.client.force_login(self.lead)
        calendar = self.client.get(reverse("zenvi:calendar"), {"tipo": "sent"})
        self.assertContains(calendar, f"AV-{saved.pk}")
        self.assertNotContains(calendar, "team@example.test")
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_manual_finding_alert_supports_infrastructure_and_keeps_preview_read_only(self):
        aws = Connection.objects.create(name="aws-demo", provider="aws")
        self.asset_a.kind = Asset.Kind.NETWORK
        self.asset_a.connection = aws
        self.asset_a.save(update_fields=["kind", "connection"])
        chat = Connection.objects.create(name="chat-infra", provider="googlechat")
        rule = AlertRule.objects.create(
            name="Canal de infra", squad=self.group_a, trigger=AlertRule.Trigger.FINDING, chat_connection=chat,
        )
        reference = Reference.objects.create(
            finding=self.finding_a, kind=Reference.Kind.VANTA, title="Risco vinculado",
        )
        self.client.force_login(self.owner)
        finding = reverse("zenvi:finding", args=[reference.finding_id])
        url = reverse("zenvi:alert_finding", args=[reference.finding_id])
        self.assertContains(self.client.get(finding), url)
        notice = {"chat": chat.pk, "action": "preview"}
        preview = self.client.post(url, notice)
        self.assertContains(preview, f"Ativo: {self.asset_a}")
        self.assertContains(preview, "Achados em aberto: 1")
        self.assertNotContains(preview, self.finding_a.title)
        self.assertIn(f"?asset={self.asset_a.pk}&status=open", preview.context["preview"]["message"])
        with patch("zenvi.tasks.send_manual_alert.delay") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                self.assertEqual(self.client.post(url, {
                    **notice, "action": "confirm", "confirmation": preview.context["preview"]["confirmation"],
                }).status_code, 302)
            args = enqueue.call_args.args
        alert = AlertDelivery.objects.get(event=AlertDelivery.MANUAL)
        self.assertEqual(alert.finding, self.finding_a)
        rule.delete()
        from .manual_alerts import send_queued_alert

        with patch("zenvi.manual_alerts.send_to_channel") as send:
            send_queued_alert(*args)
            send.assert_not_called()
        alert.refresh_from_db()
        self.assertEqual(alert.status, AlertDelivery.Status.FAILED)
        self.client.force_login(self.owner)
        session = self.client.session
        session[PREVIEW_SESSION_KEY] = self.admin.membership.pk
        session.save()
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, notice).status_code, 403)

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_google_chat_credentials_are_masked_and_rule_can_select_a_destination(self):
        self.client.force_login(self.admin)
        url = reverse("zenvi:connection_add", args=["googlechat"])
        self.assertContains(self.client.get(reverse("zenvi:connections")), "Outros")
        webhook = "https://chat.googleapis.com/v1/spaces/AAAA/messages?key=demo&token=synthetic-token-29382"
        invalid = webhook.replace("chat.googleapis.com", "chat.example.test")
        data = {"name": "chat-squad", "enabled": "on"}
        self.assertContains(self.client.post(url, {**data, "credential_token": invalid}), "Cole a URL do webhook")
        self.assertNotContains(self.client.post(url, {**data, "credential_token": invalid}), invalid)
        self.assertEqual(self.client.post(url, {**data, "credential_token": webhook}).status_code, 302)
        destination = Connection.objects.get(name="chat-squad")
        detail = self.client.get(reverse("zenvi:connection_edit", args=[destination.pk]))
        self.assertContains(detail, "•••••29382")
        self.assertNotContains(detail, webhook)
        response = self.client.post(reverse("zenvi:alert_rule_add"), {
            "name": "SLA da equipe", "squad": self.group_a.pk, "trigger": AlertRule.Trigger.SLA_DUE,
            "minimum_severity": "High", "starts_on": timezone.localdate().isoformat(), "advance_days": 3,
            "chat_connection": destination.pk, "subject": "{evento}", "message": "{squad} · {achado}", "enabled": "on",
        })
        self.assertRedirects(response, reverse("zenvi:alert_rules"), fetch_redirect_response=False)
        self.assertEqual(AlertRule.objects.get(name="SLA da equipe").chat_connection_id, destination.pk)

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef", ZENVI_APP_NAME="Painel de Segurança")
    def test_google_chat_test_sends_only_a_fixed_message_and_displays_delivery_status(self):
        connection = Connection.objects.create(name="chat-teste", provider=Connection.Provider.GOOGLECHAT, enabled=False)
        webhook = "https://chat.googleapis.com/v1/spaces/DEMO/messages?key=example&token=synthetic-demo-token"
        write_credentials(connection, {"WEBHOOK_URL": webhook})
        url = reverse("zenvi:connection_chat_test", args=[connection.pk])
        detail = reverse("zenvi:connection_edit", args=[connection.pk])
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(detail), "Enviar mensagem de teste")
        with patch("zenvi.google_chat.requests.post") as send:
            self.assertEqual(self.client.get(url).status_code, 405)
            send.assert_not_called()
            send.return_value.__enter__.return_value.status_code = 200
            response = self.client.post(url, {"text": "texto ignorado"}, follow=True)
            self.assertContains(response, "O Google Chat aceitou a mensagem de teste.")
            self.assertNotContains(response, webhook)
            send.assert_called_once()
            self.assertEqual(send.call_args.args[0], webhook)
            self.assertEqual(send.call_args.kwargs["json"], {
                "text": "[Painel de Segurança] Teste do Google Chat\n\n"
                        "Esta é uma mensagem de teste do webhook cadastrado no painel.",
            })
            send.return_value.__enter__.return_value.status_code = 403
            rejected = self.client.post(url, follow=True)
            self.assertContains(rejected, "Google Chat retornou HTTP 403.")
            self.assertNotContains(rejected, webhook)
            self.client.force_login(self.dev)
            self.assertEqual(self.client.post(url).status_code, 403)
            self.assertEqual(send.call_count, 2)
        self.assertFalse(AlertDelivery.objects.exists())

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef")
    def test_cloud_connections_import_existing_findings_without_duplication(self):
        aws = Connection.objects.create(name="aws-security", provider="aws", options={"region": "sa-east-1"})
        datadog = Connection.objects.create(name="observabilidade", provider="datadog", options={"site": "datadoghq.com"})
        write_credentials(aws, {"ACCESS_KEY": "synthetic-access-key", "SECRET_KEY": "synthetic-secret-key"})
        write_credentials(datadog, {"API_KEY": "synthetic-api-key", "APPLICATION_KEY": "synthetic-app-key"})
        aws_rows = [{"Id": "finding-test", "ProductArn": "product-test", "Title": "Achado na AWS",
                     "Severity": {"Label": "HIGH"}, "Vulnerabilities": [{"Id": "CVE-2025-11224"}]}]
        dd_rows = [{"id": "finding-test", "attributes": {"attributes": {
            "status": "open", "severity": "critical", "name": "Achado do Datadog", "cve_id": "CVE-2025-11225",
        }, "timestamp": 1765901760}}]
        with patch("boto3.client") as create_client:
            client = create_client.return_value.__enter__.return_value
            paginator = client.get_paginator.return_value
            paginator.paginate.return_value = [{"Findings": aws_rows}]
            self.assertEqual(sync_cloud_security(aws, self.owner), [])
            self.assertEqual(sync_cloud_security(aws, self.owner), [])
            client.get_paginator.assert_called_with("get_findings")
            self.assertEqual(create_client.call_args.kwargs["region_name"], "sa-east-1")
            self.assertEqual(paginator.paginate.call_args.kwargs["Filters"]["RecordState"], [
                {"Value": "ACTIVE", "Comparison": "EQUALS"},
            ])
        with patch("zenvi.cloud_security.Datadog.json", return_value=({"data": dd_rows, "meta": {}}, {})) as datadog_read:
            self.assertEqual(sync_cloud_security(datadog, self.owner), [])
            self.assertEqual(datadog_read.call_args.args[0], "/api/v2/security/findings")
            self.assertEqual(datadog_read.call_args.kwargs["params"]["filter[query]"], "@status:open")

        aws_finding = Finding.objects.get(test__zenvi_feed__connection=aws)
        self.assertIn("CVE-2025-11224", finding_vulnerability_id_strings(aws_finding))
        dd_finding = Finding.objects.get(test__zenvi_feed__connection=datadog)
        self.assertEqual(dd_finding.severity, "Critical")

    def test_sla_alert_task_accepts_defectdojo_celery_context(self):
        with patch.object(send_sla_alerts.app, "send_task") as send_task:
            send_sla_alerts.delay()
        task_name, args, kwargs = send_task.call_args.args
        self.assertEqual(task_name, send_sla_alerts.name)
        self.assertEqual(args, ())
        self.assertIn("async_user_id", kwargs)

    def test_worker_rechecks_permissions_after_the_request_is_queued(self):
        with patch("zenvi.integration_sync.run_sync") as run:
            synchronize_connections(self.dev.pk, [self.asset_a.connection_id])
            run.assert_not_called()
            synchronize_connections(self.admin.pk, [self.asset_a.connection_id])
            self.assertEqual(run.call_args.args[0].pk, self.admin.pk)
            self.assertEqual(run.call_args.kwargs, {"ids": [self.asset_a.connection_id]})

    def test_saved_dashboard_and_workbook_follow_permissions(self):
        self.client.force_login(self.dev)
        response = self.client.post(reverse("zenvi:save"), {
            "name": "CVE", "columns": ["cves", "severity"], "cve": "CVE-2025-12345",
        })
        self.assertEqual(response.status_code, 302)
        self.assertContains(self.client.get(response.url), self.finding_a.title)
        query = response.url.split("?", 1)[1]
        workbook = load_workbook(BytesIO(self.client.get(f"{reverse('zenvi:export')}?{query}").content), read_only=True)
        rows = list(workbook["Vulnerabilidades"].values)
        self.assertEqual(len(rows), 2)
        self.assertIn("CVE-2025-12345", rows[1])
        workbook.close()
        self.client.force_login(self.manager)
        self.assertEqual(self.client.get(response.url).status_code, 404)

    def test_import_and_reimport_use_native_gitlab_parser_and_sla(self):
        feed = ScanFeed.objects.create(
            name="sca", asset=self.asset_a, source=ScanFeed.Source.GITLAB, category=ScanFeed.Category.SCA,
            scan_type="GitLab Dependency Scanning Report",
        )
        report = {
            "vulnerabilities": [{
                "id": "test-finding", "name": "Dependência de teste", "description": "Registro sintético.",
                "severity": "Critical", "location": {
                    "file": "requirements.txt", "dependency": {"package": {"name": "test-pkg"}, "version": "1.0"},
                },
                "identifiers": [
                    {"type": "cve", "name": "CVE-2025-75001", "value": "CVE-2025-75001"},
                    {"type": "cve", "name": "CVE-2025-75000", "value": "CVE-2025-75000"},
                ],
            }],
            "dependency_files": [],
        }
        data = json.dumps(report).encode()
        self.assertTrue(import_report(feed.pk, self.owner, "report.json", data, job_id=1, commit="a" * 40))
        self.assertFalse(import_report(feed.pk, self.owner, "report.json", data, job_id=1))
        self.assertTrue(import_report(feed.pk, self.owner, "report.json", data, job_id=2))
        feed.refresh_from_db()
        findings = Finding.objects.filter(test=feed.test)
        self.assertEqual(findings.count(), 1)
        finding = findings.get()
        self.assertEqual(
            set(finding_vulnerability_id_strings(finding)),
            {"CVE-2025-75000", "CVE-2025-75001"},
        )
        Reference.objects.create(
            finding=finding, kind=Reference.Kind.VANTA, title="Risco de teste", url="https://vanta.example.test/risk",
        )
        self.client.force_login(self.owner)
        page = self.client.get(reverse("zenvi:dashboard"), {"cve": "CVE-2025-75001", "columns": ["imported", "links"]})
        self.assertContains(page, finding.title)
        self.assertContains(page, "Risco de teste")
        detail = self.client.get(reverse("zenvi:finding", args=[finding.pk]))
        self.assertContains(detail, "Detectado na importação")
        self.assertContains(detail, "a" * 40)
        self.assertIsNotNone(finding.sla_expiration_date)
        self.assertContains(page, "Última importação")

    def test_was_adapter_keeps_cves_and_rejects_unknown_severity(self):
        source = {
            "finding_id": "fake-id", "severity": "HIGH", "url": "https://site.example.test",
            "plugin": {"name": "Achado WAS", "cve": ["cve-2025-12345", "outro"]},
        }
        finding = normalize_was(source)
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["vulnerability_ids"], ["CVE-2025-12345"])
        with self.assertRaises(IntegrationError):
            normalize_was({**source, "severity": "Unknown"})

    def test_invalid_late_was_json_preserves_previously_imported_findings(self):
        connection = Connection.objects.create(name="tenable", provider=Connection.Provider.TENABLE)
        asset_id = str(uuid4())
        export_id = str(uuid4())
        feed = ScanFeed.objects.create(
            asset=self.asset_a, connection=connection, name="was", source=ScanFeed.Source.WAS,
            scan_type="Generic Findings Import", external_id=asset_id, close_missing=True,
        )
        existing = {
            "title": "Achado anterior", "description": "Teste", "severity": "High",
            "unique_id_from_tool": "previous",
        }
        import_report(feed.pk, self.admin, "tenable-was.json", json.dumps({"findings": [existing]}).encode())
        feed.refresh_from_db()
        old_digest = feed.last_digest
        row = {
            "asset": {"id": asset_id}, "finding_id": "new", "severity": "HIGH",
            "plugin": {"name": "Achado novo"}, "first_found": "2026-01-02T08:00:00Z",
        }
        self.assertEqual(normalize_was(row)["date"], "2026-01-02")

        def export_responses(method, path, **kwargs):
            if method == "POST":
                return json.dumps({"export_uuid": export_id}).encode(), {}
            if path.endswith("/status"):
                return b'{"status":"FINISHED","chunks_available":[1,2],"chunks_available_count":2}', {}
            if path.endswith("/chunks/1"):
                return json.dumps([row]).encode(), {}
            return b'[{"truncated":', {}

        with patch("zenvi.providers.secret", return_value="test"), patch.object(Tenable, "request", side_effect=export_responses):
            sync_selected(self.admin, name=None, ids=[connection.pk])
        connection.refresh_from_db()
        feed.refresh_from_db()
        self.assertEqual(connection.sync_state, Connection.SyncState.FAILED)
        self.assertIn("Lote 2 do Tenable WAS", connection.last_error)
        self.assertIn("JSON", connection.last_error)
        self.assertEqual(feed.last_digest, old_digest)
        self.assertEqual(list(Finding.objects.filter(test=feed.test, active=True).values_list("unique_id_from_tool", flat=True)), ["previous"])

    def test_network_tenable_rejects_a_truncated_nessus_export(self):
        connection = Connection(name="tenable", provider=Connection.Provider.TENABLE)
        with patch("zenvi.providers.secret", return_value="test"):
            tenable = Tenable(connection)
        with patch.object(tenable, "json", side_effect=[({"file": 7}, {}), ({"status": "ready"}, {})]):
            with patch.object(tenable, "request", return_value=(b"<NessusClientData_v2><Report>", {})):
                with self.assertRaisesMessage(IntegrationError, "arquivo .nessus"):
                    tenable.network_report("1")

    def test_gitlab_single_project_sync_and_search_use_the_exact_project_path(self):
        path = "org/equipe/poc"
        project = {"id": 219, "path_with_namespace": path, "default_branch": "main"}
        options = {"projects": [path]}
        validate_connection_options("gitlab", options)
        connection = Connection.objects.create(name="gitlab-poc", provider="gitlab", options=options)
        Asset.objects.filter(pk=self.asset_b.pk).update(connection=connection, gitlab_id=220)
        Reference.objects.create(
            asset=self.asset_b, kind=Reference.Kind.GITLAB, connection=connection, external_id="12",
            title="Vínculo histórico fora do escopo", url="https://gitlab.com/org/equipe-extra/b/-/issues/12",
        )

        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.json.return_value = (project, {})
            gitlab.project_metadata.return_value = {"gitlab_path": path, "default_branch": "main"}
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            gitlab.json.assert_called_once_with("/api/v4/projects/org%2Fequipe%2Fpoc", missing=True)
            gitlab.pages.assert_not_called()
            gitlab.latest_jobs.assert_not_called()
            gitlab.issue.assert_not_called()
        asset = Asset.objects.get(connection=connection, gitlab_id=219)
        self.assertEqual(asset.gitlab_path, path)

        self.client.force_login(self.owner)
        url = reverse("zenvi:code_search")
        data = {"phrase": "texto da demonstração", "method": "indexed", "asset": asset.pk}
        with patch("zenvi.code_search.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.base = "https://gitlab.com"
            gitlab.json.side_effect = [
                (project, {}),
                ([{
                    "project_id": 219, "path": "README.md", "startline": 1, "ref": "main",
                    "data": "texto da demonstração",
                }], {}),
            ]
            self.assertContains(self.client.post(url, data), "README.md#L1")

        options["projects"] = ["org/equipe/outro"]
        Connection.objects.filter(pk=connection.pk).update(options=options)
        with patch("zenvi.code_search.GitLab") as adapter:
            adapter.return_value.json.return_value = (project, {})
            self.assertContains(self.client.post(url, data), "O projeto mudou de escopo.")
            self.assertEqual(adapter.return_value.json.call_count, 1)

    def test_gitlab_sync_continues_past_inaccessible_projects_and_lists_partial_metadata(self):
        missing_path = "org/equipe/restrito"
        a = {"id": 811, "path_with_namespace": "org/equipe/repositorio-a", "default_branch": "main"}
        b = {"id": 812, "path_with_namespace": "org/equipe/repositorio-b", "default_branch": "main"}
        connection = Connection.objects.create(
            name="gitlab-lista", provider="gitlab",
            options={"projects": [missing_path, "Org/Equipe/Repositorio-A", b["path_with_namespace"]]},
        )
        stale = self.asset_a
        Asset.objects.filter(pk=stale.pk).update(connection=connection, gitlab_id=810, gitlab_path=missing_path)
        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.json.side_effect = [(None, {}), (a, {}), (b, {})]
            gitlab.project_metadata.side_effect = [
                {"owners": ["mantenedora"]}, IntegrationError("Provedor respondeu HTTP 403."),
            ]
            errors = list(sync_gitlab(connection, self.owner))

        self.assertEqual(gitlab.json.call_count, 3)
        self.assertIn(missing_path, " ".join(errors))
        self.assertIn(b["path_with_namespace"], " ".join(errors))
        self.assertEqual(Asset.objects.get(connection=connection, gitlab_id=811).owners, ["mantenedora"])
        self.assertTrue(Asset.objects.get(connection=connection, gitlab_id=812).discoverable)
        stale.refresh_from_db()
        self.assertFalse(stale.discoverable)

    def test_gitlab_sync_preserves_unchecked_repositories_after_a_temporary_provider_failure(self):
        connection = self.asset_a.connection
        connection.options = {"groups": ["org/equipe"], "projects": ["org/outro/visivel"]}
        Asset.objects.filter(pk=self.asset_a.pk).update(gitlab_id=919)
        Reference.objects.create(
            asset=self.asset_a, kind=Reference.Kind.GITLAB, connection=connection, external_id="12",
            url="https://gitlab.com/org/equipe/a/-/issues/12",
        )
        project = {"id": 920, "path_with_namespace": "org/outro/visivel"}
        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.pages.side_effect = IntegrationError("Falha de rede na integração.")
            gitlab.json.return_value = (project, {})
            gitlab.project_metadata.return_value = {}
            errors = list(sync_gitlab(connection, self.owner))
            gitlab.issue.assert_not_called()

        self.assertIn("Grupo org/equipe", errors[0])
        self.assertTrue(Asset.objects.get(connection=connection, gitlab_id=920).discoverable)
        self.asset_a.refresh_from_db()
        self.assertTrue(self.asset_a.discoverable)

    def test_gitlab_sync_recovers_a_subgroup_and_saves_inventory_before_enrichment(self):
        connection = self.asset_a.connection
        connection.options = {"groups": ["org"]}
        first = {"id": 51, "path_with_namespace": "org/docs/DOCUMENTACAO"}
        nested = {"id": 52, "path_with_namespace": "org/private/child/service"}
        results = {
            "/api/v4/groups/org/projects": [first],
            "/api/v4/groups/org/descendant_groups": [
                {"full_path": "org/docs"}, {"full_path": "org/private/child"}, {"full_path": "other/private"},
            ],
            "/api/v4/groups/org%2Fprivate%2Fchild/projects": [nested],
        }

        def metadata(_project):
            self.assertTrue(Asset.objects.filter(connection=connection, gitlab_id=52).exists())
            return {}

        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.pages.side_effect = lambda path, **_params: iter(results[path])
            gitlab.project_metadata.side_effect = metadata
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            self.assertEqual(gitlab.project_metadata.call_count, 2)
        self.assertTrue(Asset.objects.get(connection=connection, gitlab_id=52).discoverable)

    def test_gitlab_preserves_local_exclusion_and_archived_legacy_movement(self):
        connection = self.asset_a.connection
        connection.options = {"groups": ["org"], "legacy_groups": ["org/legacy"]}
        Asset.objects.filter(pk=self.asset_a.pk).update(gitlab_id=71, inventory_excluded=True)
        Asset.objects.filter(pk=self.asset_b.pk).update(gitlab_id=72)
        hidden = {"id": 71, "path_with_namespace": "org/equipe/a", "default_branch": "main"}
        legacy = {"id": 72, "path_with_namespace": "org/legacy/b", "archived": True}

        def pages(path, **params):
            if path == "/api/v4/groups/org/projects":
                self.assertEqual(params["archived"], "false")
                return iter([hidden])
            if path == "/api/v4/groups/org%2Flegacy/projects":
                self.assertNotIn("archived", params)
                return iter([legacy])
            return iter([])

        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.pages.side_effect = pages
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            self.asset_b.refresh_from_db()
            self.assertEqual(self.asset_b.gitlab_path, "org/legacy/b")
            self.assertEqual(self.asset_b.squad, self.group_b)
            observed = self.asset_b.legacy_since
            self.assertIsNotNone(observed)
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            gitlab.project_metadata.assert_not_called()
        self.asset_a.refresh_from_db()
        self.asset_b.refresh_from_db()
        self.assertTrue(self.asset_a.inventory_excluded)
        self.assertEqual(self.asset_b.legacy_since, observed)

    def test_gitlab_sync_discovers_assets_and_tracks_feed_history(self):
        connection = self.asset_a.connection
        connection.options = {
            "groups": ["org"],
            "reports": [{
                "name": "deps", "job": "sca", "path": "report.json",
                "parser": "GitLab Dependency Scanning Report", "category": "sca",
            }],
        }
        project = {"id": 218, "path_with_namespace": "org/equipe/novo"}
        with patch("zenvi.sync.GitLab") as adapter:
            gitlab = adapter.return_value
            gitlab.pages.return_value = iter([project])
            gitlab.project_metadata.return_value = {
                "gitlab_path": project["path_with_namespace"], "default_branch": "main",
                "owners": ["dev"], "languages": {"Python": 100},
                "mr_at": "2026-01-01T00:00:00+00:00",
            }
            gitlab.latest_jobs.return_value = {"sca": {"id": 10, "commit": {"id": "abc"}}}
            gitlab.artifact.return_value = b'{"vulnerabilities": []}'
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            asset = Asset.objects.get(connection=connection, gitlab_id=218)
            self.assertEqual(asset.owners, ["dev"])
            self.assertEqual(asset.mr_at.year, 2026)
            feed = ScanFeed.objects.get(asset=asset)
            self.assertEqual(feed.last_job_id, 10)
            self.assertEqual(feed.test.commit_hash, "abc")
            gitlab.pages.return_value = iter([project])
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            self.assertEqual(gitlab.artifact.call_count, 1)
            gitlab.pages.return_value = iter([])
            self.assertEqual(list(sync_gitlab(connection, self.owner)), [])
            asset.refresh_from_db()
            self.assertFalse(asset.discoverable)

    def test_workbook_import_stores_only_one_reference_on_retry(self):
        self.client.force_login(self.admin)
        workbook = Workbook()
        workbook.active.append(["finding_id", "asset_id", "tipo", "titulo", "url", "conexao", "id_externo"])
        workbook.active.append([self.finding_a.pk, None, "claude", "Artefato interno", "https://claude.ai/s/test"])
        file = BytesIO()
        workbook.save(file)
        for _ in range(2):
            response = self.client.post(
                reverse("zenvi:references"), {"file": SimpleUploadedFile("links.xlsx", file.getvalue())},
            )
            self.assertEqual(response.status_code, 302)
        self.assertEqual(self.finding_a.zenvi_references.count(), 1)

    def test_calendar_scopes_events_and_hides_email_addresses_from_team(self):
        today = timezone.localdate()
        rule = AlertRule.objects.create(
            name="Prazo", squad=self.group_a, trigger=AlertRule.Trigger.SLA_DUE, send_email=True,
        )
        delivery = AlertDelivery.objects.create(
            rule=rule, finding=self.finding_a, finding_key=self.finding_a.pk, event=rule.trigger,
            occurrence=today, channel=AlertDelivery.Channel.EMAIL, destination_key="lead@example.test",
            destination="lead@example.test", squad_name=self.group_a.name, finding_title=self.finding_a.title,
            status=AlertDelivery.Status.SENT, sent_at=timezone.now(),
        )
        self.client.force_login(self.lead)
        url = reverse("zenvi:calendar")
        page = self.client.get(url, {"dia": today.isoformat()})
        self.assertContains(page, "CVE-2025-12345")
        self.assertContains(page, f"AV-{delivery.pk}")
        self.assertNotContains(page, "lead@example.test")
        self.assertNotContains(page, self.finding_b.title)
        self.assertEqual(self.client.get(url, {"squad": self.group_b.pk}).status_code, 404)
        self.client.force_login(self.manager)
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_plan_creation_and_completion_enforce_scope(self):
        self.client.force_login(self.lead)
        url = reverse("zenvi:plan_create", args=[self.finding_a.pk])
        data = {
            "title": "Atualizar dependência", "steps": "Preparar MR e validar.",
            "due_on": timezone.localdate().isoformat(), "responsible": self.lead.pk,
            "status": ActionPlan.Status.PLANNED,
        }
        self.assertEqual(self.client.post(url, data).status_code, 302)
        plan = ActionPlan.objects.get(finding=self.finding_a)
        edit = reverse("zenvi:plan", args=[plan.pk])
        self.assertEqual(self.client.post(edit, {**data, "status": ActionPlan.Status.DONE}).status_code, 302)
        plan.refresh_from_db()
        self.assertIsNotNone(plan.completed_at)
        self.assertContains(self.client.get(reverse("zenvi:calendar")), plan.title)
        self.assertEqual(self.client.post(reverse("zenvi:plan_create", args=[self.finding_b.pk]), data).status_code, 404)

    def test_assessments_create_and_redirect_legacy_views_without_pro_promotion(self):
        self.client.force_login(self.owner)
        today = timezone.localdate()
        self.assertRedirects(
            self.client.get(reverse("active_engagements")), f"{reverse('zenvi:assessments')}?status=ativa",
            fetch_redirect_response=False,
        )
        self.assertNotContains(self.client.get(reverse("dashboard")), "Upgrade to Pro")
        self.assertNotContains(self.client.get(reverse("support")), "Book a demo")
        self.assertContains(self.client.get(reverse("zenvi:assessments")), self.asset_a.gitlab_path)
        self.assertEqual(self.client.post(reverse("zenvi:assessment_new"), {
            "asset": self.asset_a.pk, "name": "Revisão de dependências", "description": "Escopo de teste",
            "start": today.isoformat(), "end": (today + timedelta(days=7)).isoformat(),
        }).status_code, 302)
        self.assertTrue(Engagement.objects.filter(name="Revisão de dependências", product_id=self.asset_a.product_id).exists())

    @override_settings(DB_KEY="0123456789abcdef0123456789abcdef", ZENVI_ALERTS_ENABLED=True,
                       ZENVI_ALERT_FROM="alerts@example.test", ZENVI_SMTP_CONFIGURED=True,
                       EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_alert_preview_is_read_only_and_actual_dispatch_is_deduplicated(self):
        self.lead.email = "responsavel@example.test"
        self.lead.first_name = "Mariana"
        self.lead.save(update_fields=["email", "first_name"])
        self.group_a.alert_owners.add(self.lead)
        destination = Connection.objects.create(name="chat-seguranca", provider=Connection.Provider.GOOGLECHAT)
        webhook = "https://chat.googleapis.com/v1/spaces/AAAA/messages?key=test-key&token=synthetic-token"
        write_credentials(destination, {"WEBHOOK_URL": webhook})
        rule = AlertRule.objects.create(
            name="Novo CVE", squad=self.group_a, trigger=AlertRule.Trigger.CRITICAL, send_email=True,
            chat_connection=destination, enabled=True, message="{nome} ({email}) · {cves}", subject="{evento} · {squad}",
        )
        self.client.force_login(self.admin)
        page = self.client.get(reverse("zenvi:alert_preview", args=[rule.pk]))
        self.assertContains(page, "Mariana (responsavel@example.test)")
        self.assertEqual(AlertDelivery.objects.count(), 0)
        with patch("zenvi.google_chat.requests.post") as post:
            post.return_value.__enter__.return_value.status_code = 200
            self.assertEqual(run_alerts()[AlertDelivery.Status.SENT], 2)
            self.assertEqual(run_alerts()[AlertDelivery.Status.SENT], 0)
            self.assertEqual(post.call_count, 1)
            self.assertEqual(post.call_args.args[0], webhook)
            self.assertIn("Mariana", post.call_args.kwargs["json"]["text"])
            self.assertNotIn("responsavel@example.test", post.call_args.kwargs["json"]["text"])
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["responsavel@example.test"])
        self.assertEqual(AlertDelivery.objects.filter(sent_at__isnull=False, finding=self.finding_a).count(), 2)

    @override_settings(ZENVI_ALERTS_ENABLED=False)
    def test_uncertain_webhook_delivery_is_never_retried_automatically(self):
        destination = Connection.objects.create(name="chat-seguranca", provider=Connection.Provider.GOOGLECHAT)
        rule = AlertRule.objects.create(
            name="Críticos", squad=self.group_a, trigger=AlertRule.Trigger.FINDING,
            minimum_severity=AlertRule.Severity.CRITICAL, chat_connection=destination, enabled=True,
        )
        with patch("zenvi.alerts.send_notice", return_value=(AlertDelivery.Status.UNKNOWN, "Falha de confirmação")) as send:
            self.assertEqual(run_alerts(rule_id=rule.pk)[AlertDelivery.Status.UNKNOWN], 1)
            self.assertEqual(run_alerts(rule_id=rule.pk, retry_failed=True)[AlertDelivery.Status.UNKNOWN], 0)
            self.assertEqual(send.call_count, 1)
        self.assertIsNone(AlertDelivery.objects.get(rule=rule).sent_at)

    @override_settings(
        ALLOWED_HOSTS=["192.0.2.10"],
        CSRF_TRUSTED_ORIGINS=["https://192.0.2.10:8080"],
        CSRF_COOKIE_SECURE=True,
        ZENVI_AUTH_MODE="local",
    )
    def test_https_login_preserves_the_same_origin_referer_for_csrf(self):
        password = "Passphrase!DaDemo25"
        self.lead.set_password(password)
        self.lead.save(update_fields=["password"])
        browser = Client(enforce_csrf_checks=True)
        url = reverse("zenvi-login")
        host = "192.0.2.10:8080"
        request_options = {"secure": True, "HTTP_HOST": host}
        page = browser.get(url, **request_options)
        self.assertContains(page, '<meta name="referrer" content="same-origin">', html=True)
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page.content.decode())[1]
        credentials = {"username": self.lead.username, "password": password, "csrfmiddlewaretoken": token}

        self.assertEqual(browser.post(url, credentials, **request_options).status_code, 403)
        signed_in = browser.post(url, credentials, HTTP_REFERER=f"https://{host}{url}", **request_options)
        self.assertRedirects(signed_in, reverse("zenvi:dashboard"), fetch_redirect_response=False)
        self.assertEqual(browser.session["_auth_user_id"], str(self.lead.pk))

    @override_settings(ZENVI_APP_NAME="Painel de Segurança")
    def test_login_uses_the_configured_display_name(self):
        response = self.client.get(reverse("zenvi-login"))
        self.assertContains(response, "Entrar · Painel de Segurança")

    def test_login_logo_upload_is_publicly_displayed_and_reencoded(self):
        self.client.force_login(self.admin)
        upload = BytesIO()
        Image.new("RGB", (32, 16), "#0b635e").save(upload, format="JPEG")
        response = self.client.post(reverse("zenvi_admin:zenvi_loginbranding_add"), {
            "logo_upload": SimpleUploadedFile("logo.jpg", upload.getvalue(), content_type="image/jpeg"),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(LoginBranding.objects.count(), 1)
        self.client.logout()
        self.assertContains(self.client.get(reverse("zenvi-login")), "Logo da empresa")
        logo = self.client.get(reverse("zenvi-login-logo"))
        self.assertEqual(logo["Content-Type"], "image/png")
        self.assertEqual(Image.open(BytesIO(logo.content)).format, "PNG")

    @override_settings(ZENVI_AUTH_MODE="okta", ZENVI_OKTA_ISSUER="https://zenvi.okta.example",
                       ZENVI_OKTA_CLIENT_ID="client-zenvi", ZENVI_OKTA_CLIENT_SECRET="test-secret",
                       SITE_URL="https://zenvi.example.test")
    def test_okta_flow_validates_a_signed_id_token_and_requires_local_binding(self):
        issuer = "https://zenvi.okta.example"
        username = self.lead.username
        identity = OktaIdentity.objects.create(user=self.lead, issuer=issuer, subject="00u-zenvi")
        self.lead.set_password("senha-local-de-teste")
        self.lead.save(update_fields=["password"])
        login_url = reverse("zenvi-login")
        page = self.client.get(login_url)
        self.assertContains(page, "Entrar com Okta")
        self.assertNotContains(page, 'name="password"')
        self.assertContains(self.client.post(login_url, {
            "username": username, "password": "senha-local-de-teste",
        }), "Entrar com Okta", status_code=405)
        self.client.force_login(self.lead)
        self.assertEqual(self.client.get(reverse("zenvi:dashboard")).status_code, 302)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
        public_key["kid"] = "zenvi-signing"
        metadata = {
            "issuer": issuer, "authorization_endpoint": issuer + "/oauth2/v1/authorize",
            "token_endpoint": issuer + "/oauth2/v1/token", "jwks_uri": issuer + "/oauth2/v1/keys",
        }
        claims = {}

        def provider(url, method="GET", **kwargs):
            if url.endswith(".well-known/openid-configuration"):
                return metadata
            if url == metadata["jwks_uri"]:
                return {"keys": [public_key]}
            self.assertEqual(url, metadata["token_endpoint"])
            self.assertEqual(method, "POST")
            self.assertEqual(kwargs["auth"], ("client-zenvi", "test-secret"))
            self.assertEqual(kwargs["data"]["redirect_uri"], "https://zenvi.example.test/login/okta/callback")
            self.assertGreaterEqual(len(kwargs["data"]["code_verifier"]), 43)
            return {"id_token": jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": public_key["kid"]})}

        with patch("zenvi.okta.fetch_json", side_effect=provider):
            def request_token(subject, *, nonce_override=None, audience="client-zenvi", groups=None):
                claims.pop("groups", None)
                if groups is not None:
                    claims["groups"] = groups
                start = self.client.get(reverse("zenvi-okta-start"), {"next": "//evil.example"})
                redirect_args = parse_qs(urlsplit(start.url).query)
                self.assertEqual(redirect_args["code_challenge_method"], ["S256"])
                expected = "openid profile email groups" if groups is not None else "openid"
                self.assertEqual(redirect_args["scope"], [expected])
                now = int(timezone.now().timestamp())
                claims.update({
                    "sub": subject, "iss": issuer, "aud": audience, "iat": now, "exp": now + 300,
                    "nonce": nonce_override or redirect_args["nonce"][0],
                })
                return self.client.get(reverse("zenvi-okta-callback"), {
                    "code": "authorization-code", "state": redirect_args["state"][0],
                })

            self.assertEqual(request_token("unknown").status_code, 403)
            self.assertEqual(request_token("00u-zenvi", nonce_override="wrong-nonce").status_code, 400)
            self.assertEqual(request_token("00u-zenvi", audience="wrong-client").status_code, 400)
            self.assertRedirects(request_token("00u-zenvi"), reverse("zenvi:dashboard"))
            self.assertEqual(self.client.session[SESSION_IDENTITY_KEY], identity.pk)
            self.assertEqual(self.client.get(reverse("change_password")).status_code, 403)
            identity.delete()
            self.assertEqual(self.client.get(reverse("zenvi:dashboard")).status_code, 302)

            self.group_a.okta_group = "security-team-a"
            self.group_a.save(update_fields=["okta_group"])
            self.assertRedirects(request_token("new-user", groups=["security-team-a"]), reverse("zenvi:dashboard"))
            managed = OktaIdentity.objects.get(issuer=issuer, subject="new-user")
            self.assertTrue(managed.managed_by_okta)
            self.assertLessEqual(self.client.session.get_expiry_age(), 3600)
            self.assertContains(self.client.get(reverse("zenvi:finding", args=[self.finding_a.pk])), self.finding_a.title)
            self.assertEqual(self.client.get(reverse("zenvi:finding", args=[self.finding_b.pk])).status_code, 404)
            self.client.logout()
            self.assertEqual(request_token("new-user", groups=[]).status_code, 403)

    def test_code_search_respects_repository_scope_and_masks_snippets(self):
        Asset.objects.filter(pk=self.asset_a.pk).update(gitlab_id=101)
        Asset.objects.filter(pk=self.asset_b.pk).update(gitlab_id=102)
        self.asset_a.connection.options = {"groups": ["org"]}
        self.asset_a.connection.save(update_fields=["options"])
        self.client.force_login(self.lead)
        url = reverse("zenvi:code_search")
        secret = "AKIA" + "EXAMPLE" * 2 + "00"
        with patch("zenvi.code_search.GitLab") as mock:
            client = mock.return_value
            client.base = "https://gitlab.com"
            client.json.side_effect = [
                ({"path_with_namespace": self.asset_a.gitlab_path, "default_branch": "main"}, {}),
                ([
                    {"project_id": 101, "path": "docs/exemplo.txt", "startline": 8, "ref": "main",
                     "data": f"Outro texto\nJOSUE esta assim\nJOSUE esta assim, token = {secret}"},
                    {"project_id": 102, "path": "outro.txt", "startline": 1, "ref": "main", "data": "JOSUE esta assim"},
                ], {}),
            ]
            response = self.client.post(url, {"phrase": "josue esta assim", "method": "indexed", "asset": self.asset_a.pk})
            self.assertContains(response, "JOSUE esta assim")
            self.assertContains(response, "docs/exemplo.txt#L9")
            self.assertContains(response, "[valor ocultado]")
            self.assertNotContains(response, secret)
            self.assertNotContains(response, "outro.txt")
            response = self.client.post(url, {"phrase": secret, "method": "indexed", "asset": self.asset_a.pk})
            self.assertContains(response, "use a busca direta")
            self.assertNotContains(response, secret)
            response = self.client.post(url, {"phrase": "qualquer termo", "method": "indexed", "asset": self.asset_b.pk})
            self.assertContains(response, "Select a valid choice")
            self.assertEqual(mock.call_count, 1)
        self.client.force_login(self.manager)
        self.assertEqual(self.client.get(url).status_code, 403)

    def test_archive_search_does_not_send_the_phrase_to_gitlab(self):
        archive = BytesIO()
        with ZipFile(archive, "w") as output:
            output.writestr("repo-a/docs/runbook.txt", "abc\nJOSUE esta assim\ndef")
            output.writestr("repo-a/docs/../../unsafe.txt", "JOSUE esta assim")
            output.writestr("repo-a/blob.bin", b"\0JOSUE esta assim")
        with patch("zenvi.code_search.GitLab") as mock:
            client = mock.return_value
            client.base = "https://gitlab.com"
            client.request.return_value = (archive.getvalue(), {})
            result = archive_matches(client, self.asset_a, "main", "JOSUE esta assim")
            self.assertEqual([(row.file, row.line) for row in result.matches], [("docs/runbook.txt", 2)])
            self.assertNotIn("JOSUE", str(client.request.call_args))

    def test_leak_report_preserves_coordinates_and_discards_credential_and_raw_text(self):
        feed = ScanFeed.objects.create(
            name="gitleaks", asset=self.asset_a, source=ScanFeed.Source.MANUAL,
            category=ScanFeed.Category.APP, scan_type="Gitleaks Scan",
        )
        marker = "SENSITIVE-EXAMPLE-TO-DISCARD"
        data = json.dumps([{
            "RuleID": "aws-access-token", "File": "deploy/example.env", "StartLine": 42,
            "Commit": "a" * 40, "Secret": marker, "Match": marker, "Description": marker, "Message": marker,
        }]).encode()
        self.assertTrue(import_report(feed.pk, self.owner, "gitleaks.json", data))
        feed.refresh_from_db()
        finding = Finding.objects.get(test=feed.test)
        self.assertEqual((finding.file_path, finding.line, finding.severity), ("deploy/example.env", 42, "Critical"))
        self.assertNotIn(marker, f"{finding.title}\n{finding.description}")
        self.client.force_login(self.lead)
        response = self.client.get(reverse("zenvi:leaks"), {"aws": "on"})
        self.assertContains(response, "deploy/example.env")
        self.assertContains(response, ":42")
        self.assertNotContains(response, marker)
