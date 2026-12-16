from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Finding, Product, Product_Type, Test, Test_Type

from .code_search import Match, SearchResult
from .cve_catalog import refresh_catalog
from .deployment_evidence import deployment_rows, dotnet_evidence
from .importers import reported_cves
from .models import Asset, Connection, CveRecord, Membership, RepositoryAlert, ScanFeed, Squad
from .providers import HttpIntegrationError
from .repository_security import github_alerts, refresh_security_reports
from .repository_refresh import refresh_repository_inventory
from .technology_inventory import endpoint_url, repository_evidence
from .tenable_inventory import exclusion_keys, prepare_network_report


@override_settings(SECRET_KEY="local-catalog-tests")
class InventoryExtensionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.admin = users.create_user("inventory-admin")
        cls.dev = users.create_user("inventory-dev")
        cls.sre = users.create_user("inventory-sre")
        cls.squad = Squad.objects.create(name="Plataforma")
        Membership.objects.create(user=cls.admin, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.dev, role=Membership.Role.DEV).squads.add(cls.squad)
        Membership.objects.create(user=cls.sre, role=Membership.Role.SRE)
        cls.group = Product_Type.objects.create(name="Catalog fixtures")
        cls.gitlab = Connection.objects.create(name="catalog-gitlab", provider="gitlab")
        cls.tenable = Connection.objects.create(name="catalog-tenable", provider="tenable")
        cls.project = cls.repo("busca-com-resultado", 301, cls.squad)
        cls.empty = cls.repo("busca-sem-resultado", 302, cls.squad)
        cls.restricted = cls.repo("projeto-restrito", 303)

    @classmethod
    def repo(cls, name, identifier, squad=None):
        return Asset.objects.create(
            product=Product.objects.create(name=name, prod_type=cls.group, description="Test repository"),
            connection=cls.gitlab, gitlab_id=identifier, gitlab_path=f"empresa/plataforma/{name}",
            squad=squad, languages={"Python": 100},
        )

    def test_search_collapses_groups_and_omits_projects_without_matches(self):
        self.client.force_login(self.dev)
        hit = Match(self.project.gitlab_path, "main.py", 3, "frase de teste", "")
        with patch("zenvi.repository_views.search_projects", return_value=[SearchResult([hit]), SearchResult([])]):
            response = self.client.post(reverse("zenvi:code_search"), {"phrase": "frase", "method": "indexed"})
        self.assertContains(response, 'data-group="empresa/plataforma"')
        self.assertContains(response, "main.py")
        tree = response.context["folders"]
        projects = [repo["path"] for root in tree for folder in root.folders() for repo in folder.projects]
        self.assertEqual(projects, [self.project.gitlab_path])
        self.assertNotContains(response, f'title="{self.empty.gitlab_path}"')

    def test_endpoints_search_respects_scope_and_strips_credentials_and_parameters(self):
        self.project.deployment_urls = [{"url": "https://edge.example.com/health?key=example", "source": "Ingress"}]
        self.project.save(update_fields=["deployment_urls"])
        self.restricted.published_urls = "https://restricted.example.com"
        self.restricted.save(update_fields=["published_urls"])
        self.client.force_login(self.dev)
        response = self.client.get(reverse("zenvi:endpoints"), {"q": "example.com"})
        self.assertContains(response, "https://edge.example.com/health")
        self.assertNotContains(response, "?key=example")
        self.assertNotContains(response, "restricted.example.com")
        detail = reverse("zenvi:project_technology", args=[self.project.pk])
        self.assertEqual(self.client.post(detail, {"published_urls": "https://site.example.com"}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(detail, {"published_urls": "https://site.example.com?token=test"}).status_code, 302)
        self.project.refresh_from_db()
        self.assertEqual(self.project.published_urls, "https://site.example.com")
        self.assertEqual(endpoint_url("https://user:password@example.com"), "")
        self.assertEqual(endpoint_url("http://127.0.0.1"), "")

    def test_versions_and_cve_candidates_use_local_evidence_and_respect_project_scope(self):
        identifier = "CVE-2026-12345"
        record = {"cve": {
            "id": identifier, "published": "2026-01-01T10:00:00.000", "lastModified": "2026-01-02T11:00:00.000",
            "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Test CVE"}],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", "versionEndExcluding": "3.12.4"},
            ]}]}],
        }}
        for asset, version in ((self.project, "3.12.3"), (self.empty, "3.12.4"), (self.restricted, "3.12.3")):
            asset.technology_evidence = [
                {"language": "Python", "name": "Python", "version": version, "exact": True, "source": ".python-version"},
            ]
            asset.save(update_fields=["technology_evidence"])
        with patch("zenvi.cve_catalog.nvd_page", return_value={"vulnerabilities": [record], "totalResults": 1}):
            self.assertEqual(refresh_catalog(), 1)
            self.assertEqual(refresh_catalog(), 1)
        self.assertTrue(timezone.is_aware(CveRecord.objects.get(pk=identifier).modified_at))
        self.client.force_login(self.dev)
        page = self.client.get(reverse("zenvi:technologies"), {"language": "Python", "version": "3.12"})
        self.assertContains(page, "3.12.4")
        self.assertNotContains(page, self.restricted.gitlab_path)
        with patch("zenvi.cve_catalog.nvd_page") as remote:
            page = self.client.get(reverse("zenvi:cve_lookup"), {"cve": identifier})
            remote.assert_not_called()
        self.assertContains(page, self.project.gitlab_path)
        self.assertNotContains(page, self.empty.gitlab_path)
        self.assertNotContains(page, self.restricted.gitlab_path)

    def test_evidence_reads_only_known_configuration_and_extracts_versions_and_ingress(self):
        with patch("zenvi.providers.GitLab") as client_type:
            client = client_type()
            client.pages.return_value = [
                {"type": "blob", "name": name} for name in (".python-version", "ingress.yaml", "tool.py", "requirements.txt")
            ]

            files = {
                ".python-version": b"3.12.3", "ingress.yaml": b"- host: api.example.com",
                "requirements.txt": b"Django==5.2.1",
            }
            client.request.side_effect = lambda method, path, **kwargs: (files[path.rsplit("/", 2)[-2]], {})
            versions, urls = repository_evidence(client, 301, "commit-example")
        self.assertEqual({item["version"] for item in versions}, {"3.12.3", "5.2.1"})
        self.assertEqual(urls, [{"source": "ingress.yaml", "url": "https://api.example.com"}])
        self.assertEqual(client.request.call_count, 3)

    def test_refresh_batch_checks_current_source_scope_and_preserves_confirmed_endpoints(self):
        self.gitlab.options = {"groups": ["empresa/plataforma"]}
        self.gitlab.save(update_fields=["options"])
        for asset in (self.project, self.empty):
            asset.default_branch = "main"
            asset.commit_sha = "observed-commit"
            asset.published_urls = "https://confirmed.example.com"
            asset.save(update_fields=["default_branch", "commit_sha", "published_urls"])

        with patch.dict("zenvi.repository_refresh.CLIENTS", {"gitlab": self.fake_gitlab}):
            self.assertEqual(refresh_repository_inventory(limit=1), 1)
            self.assertEqual(refresh_repository_inventory(limit=1), 0)
            self.assertEqual(refresh_repository_inventory(limit=1), 0)
        self.project.refresh_from_db()
        self.empty.refresh_from_db()
        self.assertEqual(self.project.evidence_commit, "observed-commit")
        self.assertEqual(self.project.technology_evidence[0]["version"], "3.12.3")
        self.assertEqual(self.project.deployment_urls[0]["url"], "https://published.example.com")
        self.assertEqual(self.project.published_urls, "https://confirmed.example.com")
        self.assertIsNone(self.empty.evidence_at)

    def fake_gitlab(self, connection):
        from types import SimpleNamespace

        def json_get(path, **kwargs):
            if path.endswith("/environments"):
                return [{"external_url": "https://published.example.com"}], {}
            if path.endswith("/301"):
                return {"path_with_namespace": self.project.gitlab_path}, {}
            return {"path_with_namespace": "unrelated/generated-path"}, {}

        return SimpleNamespace(
            json=json_get, pages=lambda *args, **kwargs: [{"name": ".python-version", "type": "blob"}],
            request=lambda *args, **kwargs: (b"3.12.3", {}),
        )

    def test_tenable_can_create_independent_assets_disable_uuid_and_exclude_network_hosts(self):
        self.client.force_login(self.admin)
        identifier = str(uuid4())
        source = reverse("zenvi:connection_source", args=[self.tenable.pk, "was"])
        response = self.client.post(source, {"asset_name": "Site Tenable", "name": "site", "category": "app", "external_id": identifier})
        self.assertEqual(response.status_code, 302)
        feed = ScanFeed.objects.get(external_id=identifier)
        self.assertEqual(feed.asset.kind, Asset.Kind.WEB)
        self.assertIsNone(feed.asset.gitlab_id)
        scope = reverse("zenvi:tenable_source_settings", args=[self.tenable.pk, feed.pk])
        self.assertEqual(self.client.post(scope, {}).status_code, 302)
        feed.refresh_from_db()
        self.assertFalse(feed.enabled)
        nessus = (
            f'<NessusClientData_v2><Report><ReportHost name="excluded"><HostProperties>'
            f'<tag name="host-uuid">{identifier}</tag></HostProperties></ReportHost>'
            '<ReportHost name="web"><HostProperties><tag name="operating-system">Linux</tag>'
            '</HostProperties><ReportItem severity="3"/></ReportHost></Report></NessusClientData_v2>'
        ).encode()
        payload, hosts, removed = prepare_network_report(nessus, exclusion_keys(identifier))
        self.assertTrue(removed)
        self.assertNotIn(b'excluded', payload)
        self.assertEqual([(host["name"], host["systems"], host["findings"]) for host in hosts], [("web", ["Linux"], 1)])
        self.client.force_login(self.sre)
        self.assertEqual(self.client.get(reverse("zenvi:infrastructure")).status_code, 200)
        self.assertEqual(self.client.get(reverse("zenvi:tenable_findings", args=[feed.pk])).status_code, 404)
        self.assertEqual(self.client.post(scope, {}).status_code, 403)

    def test_gitlab_ultimate_keeps_severity_counts_and_complete_snapshot(self):
        self.gitlab.options = {"projects": [self.project.gitlab_path]}
        self.gitlab.save(update_fields=["options"])
        context = {"state": "DETECTED", "reportType": "DEPENDENCY_SCANNING", "detectedAt": "2026-12-01T11:00:00Z"}
        rows = [
            {
                **context, "id": str(number), "title": f"Achado {number}", "severity": "CRITICAL" if number < 4 else "HIGH",
                "identifiers": [{"externalId": "CVE-2026-12345"}], "vulnerabilityPath": f"/org/repo/-/security/vulnerabilities/{number}",
                "location": {"file": "requirements.txt", "dependency": {"package": {"name": "example-package"}, "version": "1.2.3"}},
            }
            for number in range(31)
        ]

        def response(path, **options):
            if path.startswith("/api/v4/projects"):
                return {"path_with_namespace": self.project.gitlab_path}, {}
            cursor = options["json"]["variables"]["after"]
            self.assertEqual(options["method"], "POST")
            self.assertEqual(options["header_overrides"], {"Authorization": "Bearer fake-token"})
            self.assertIn("query ProjectSecurityReport", options["json"]["query"])
            return {"data": {"project": {"vulnerabilities": {
                "nodes": rows[4:] if cursor else rows[:4],
                "pageInfo": {"hasNextPage": not cursor, "endCursor": None if cursor else "next-batch"},
            }}}}, {}

        with patch.dict("zenvi.repository_security.CLIENTS", {"gitlab": lambda connection: SimpleNamespace(base="https://gitlab.com", headers={"PRIVATE-TOKEN": "fake-token"}, json=response)}):
            self.assertEqual(refresh_security_reports(asset_id=self.project.pk), 1)
            self.assertEqual(refresh_security_reports(asset_id=self.project.pk), 1)
        self.project.refresh_from_db()
        self.assertEqual(self.project.security_status["gitlab"]["counts"], {"CRITICAL": 4, "HIGH": 27})
        self.assertEqual(RepositoryAlert.objects.filter(asset=self.project).count(), 31)

        def denied(path, **options):
            if path == "/api/graphql":
                return {"data": {"project": {"vulnerabilities": None}}}, {}
            return {"path_with_namespace": self.project.gitlab_path}, {}

        with patch.dict("zenvi.repository_security.CLIENTS", {"gitlab": lambda connection: SimpleNamespace(base="https://gitlab.com", headers={}, json=denied)}):
            refresh_security_reports(asset_id=self.project.pk)
        self.project.refresh_from_db()
        self.assertIn("read_api", self.project.security_status["gitlab"]["error"])
        self.assertEqual(RepositoryAlert.objects.filter(asset=self.project, present=True).count(), 31)
        self.client.force_login(self.dev)
        page = self.client.get(reverse("zenvi:project_security", args=[self.project.pk]), {"severity": "CRITICAL"})
        self.assertContains(page, "Críticas 4")
        self.assertContains(page, "Altas 27")
        self.assertContains(page, "requirements.txt")
        self.assertContains(page, "example-package")
        self.assertEqual(page.context["page"].paginator.count, 4)

    def test_business_unit_tree_and_project_cve_combine_sources_without_leaking_other_squads(self):
        identifier = "CVE-2026-12345"
        self.squad.business_unit = "Produtos"
        self.squad.save(update_fields=["business_unit"])
        self.restricted.squad = Squad.objects.create(name="Controles", business_unit="Corporativo")
        self.restricted.save(update_fields=["squad"])
        self.project.gitlab_path = "empresa/plataforma/backend/busca-com-resultado"
        self.project.mr_at = timezone.now()
        self.project.mr_url = "https://gitlab.com/empresa/plataforma/backend/busca-com-resultado/-/merge_requests/10"
        self.project.security_status = {"gitlab": {"success_at": self.project.mr_at.isoformat()}}
        self.project.save(update_fields=["gitlab_path", "mr_at", "mr_url", "security_status"])
        for asset in (self.project, self.restricted):
            RepositoryAlert.objects.create(
                asset=asset, source="gitlab", external_id="one", title="Registro do GitLab",
                cves=[identifier], state="DETECTED", severity="HIGH", is_open=True,
                location={"file": "package-lock.json", "package": "example-package"},
            )
        date = timezone.localdate()
        now = timezone.now()
        engagement = Engagement.objects.create(product=self.project.product, name="CI", target_start=date, target_end=date)
        test_type = Test_Type.objects.create(name="Relatório de CI sintético")
        test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=now, target_end=now)
        Finding.objects.create(
            test=test, title="Registro importado", severity="High", description="Teste",
            reporter=self.admin, cve=identifier, active=True, file_path="app/dependencies.txt", line=12,
        )

        self.client.force_login(self.dev)
        filters = {"business_unit": "produtos", "cve": identifier}
        page = self.client.get(reverse("zenvi:inventory"), filters)
        self.assertContains(page, 'data-group="empresa/plataforma/backend"')
        self.assertContains(page, self.project.mr_url)
        self.assertNotContains(page, self.empty.gitlab_path)
        self.assertNotContains(page, "Corporativo")
        all_cves = self.client.get(reverse("zenvi:inventory"), {"has_cve": "on"})
        self.assertEqual(all_cves.context["repository_total"], 1)
        page = self.client.get(reverse("zenvi:central_dashboard"), {**filters, "group": "empresa/plataforma"})
        self.assertContains(page, self.project.gitlab_path)
        self.assertNotContains(page, self.restricted.gitlab_path)

        page = self.client.get(reverse("zenvi:project_security", args=[self.project.pk]), {"cve": identifier})
        self.assertContains(page, "package-lock.json")
        self.assertContains(page, "app/dependencies.txt:12")
        self.assertContains(page, "Registro do GitLab")
        self.assertContains(page, "Registro Importado")
        self.assertEqual(self.client.get(reverse("zenvi:project_security", args=[self.restricted.pk])).status_code, 404)

        with patch("zenvi.catalog_views.find_record", return_value=None):
            page = self.client.get(reverse("zenvi:cve_lookup"), {"cve": identifier})
        self.assertEqual(page.context["matched_projects"], 1)
        self.assertNotContains(page, "Corporativo")

        page = self.client.get(reverse("zenvi:dashboard"), {"view": "executivo"})
        self.assertEqual(
            [(row["business_unit"], row["projects"], row["with_cve"], row["checked"], row["pending"])
             for row in page.context["gitlab_coverage"]],
            [("Produtos", 2, 1, 1, 1)],
        )

    def test_github_follows_cursor_and_keeps_cve_from_advisory(self):
        path = "/repos/empresa/plataforma/dependabot/alerts"
        advisory = {"summary": "Atualização pendente", "severity": "high", "identifiers": [{"value": "CVE-2026-12345"}]}
        calls = []

        def response(url, **options):
            calls.append(options["params"])
            number = len(calls)
            return [{"number": number, "state": "open", "security_advisory": advisory}], {
                "Link": f'<https://api.github.com{path}?after=987>; rel="next"' if number == 1 else "",
            }

        client = SimpleNamespace(base="https://api.github.com", json=response)
        items = list(github_alerts(client, SimpleNamespace(github_path="empresa/plataforma"), "dependabot"))
        self.assertEqual(calls, [{"per_page": 60}, {"per_page": 60, "after": "987"}])
        self.assertTrue(all(item["cves"] == ["CVE-2026-12345"] for item in items))

    def test_cve_lookup_includes_direct_repository_alerts_and_imported_infrastructure(self):
        identifier = "CVE-2026-12345"
        RepositoryAlert.objects.create(asset=self.project, source="gitlab", external_id="unique", title="Alerta GitLab",
                                       cves=[identifier], state="DETECTED", severity="HIGH", is_open=True)
        infra = Asset.objects.create(
            kind=Asset.Kind.NETWORK, product=Product.objects.create(name="Infra de teste", description="Infra", prod_type=self.group),
        )
        today = timezone.localdate()
        engagement = Engagement.objects.create(product=infra.product, name="Redes", target_start=today, target_end=today)
        test_type = Test_Type.objects.create(name="Relatório de redes sintético")
        test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=timezone.now(), target_end=timezone.now())
        feed = ScanFeed.objects.create(asset=infra, source="network", name="test-network", category="infra", scan_type="Tenable Scan", test=test)
        Finding.objects.create(test=feed.test, title="Achado Redes", description="Teste", severity="Critical", reporter=self.admin, cve=identifier)
        with patch("zenvi.catalog_views.find_record", return_value=None):
            self.client.force_login(self.admin)
            page = self.client.get(reverse("zenvi:cve_lookup"), {"cve": identifier})
            self.assertContains(page, "Alerta GitLab")
            self.assertContains(page, "Achado Redes")
            self.assertContains(page, "Tenable Redes")
            self.client.force_login(self.dev)
            page = self.client.get(reverse("zenvi:cve_lookup"), {"cve": identifier})
            self.assertContains(page, "Alerta GitLab")
            self.assertNotContains(page, "Achado Redes")

    def test_dotnet_yaml_argo_and_tenable_exact_host_correlation(self):
        targets = dotnet_evidence("src/App.csproj", "<Project><TargetFrameworks>net8.0;net10.0</TargetFrameworks></Project>")
        self.assertEqual({row["version"] for row in targets}, {"net8.0", "net10.0"})
        self.assertFalse(any(row["exact"] for row in targets))
        yaml = """
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: projeto-teste
spec:
  source:
    repoURL: https://gitlab.com/empresa/plataforma/busca-com-resultado.git
    path: deploy/poc
    targetRevision: main
  destination:
    namespace: testes
"""
        self.empty.deployment_evidence = deployment_rows(yaml, "argo/example.yaml")
        self.empty.save(update_fields=["deployment_evidence"])
        self.project.web_url = "https://gitlab.com/empresa/plataforma/busca-com-resultado"
        self.project.published_urls = "https://api.example.com"
        self.project.application_kind = "backend"
        self.project.deployment_evidence = [
            {"kind": "Deployment", "name": "app-kube", "file": "deploy/poc/app.yaml", "namespace": "testes"},
        ]
        self.project.save(update_fields=["web_url", "published_urls", "application_kind", "deployment_evidence"])
        ScanFeed.objects.create(asset=self.empty, connection=self.tenable, source="network", category="infra",
                                name="rede-poc", scan_type="Tenable Scan", tenable_hosts=[{"fqdn": "api.example.com"}])
        self.client.force_login(self.admin)
        page = self.client.get(reverse("zenvi:central_dashboard"), {"exposure": "public", "kind": "backend", "provider": "gitlab"})
        self.assertContains(page, "projeto-teste")
        self.assertContains(page, "testes")
        self.assertContains(page, "api.example.com")
        self.assertContains(page, "rede-poc")
        self.assertContains(page, "app-kube")
        self.assertEqual(page.context["page"].object_list[0]["argo"][0]["related"][0]["name"], "app-kube")
        self.assertNotContains(page, self.restricted.gitlab_path)

    def test_tenable_diagnosis_separates_401_and_does_not_echo_the_pair(self):
        self.client.force_login(self.admin)
        with patch("zenvi.providers.secret", side_effect=["access-pair", "secret-pair"]), patch(
            "zenvi.providers.Client.request", side_effect=HttpIntegrationError(401),
        ) as request:
            reply = self.client.post(reverse("zenvi:test_tenable", args=[self.tenable.pk]), {"product": "was"}, follow=True)
        self.assertContains(reply, "Tenable WAS HTTP 401")
        self.assertNotContains(reply, "secret-pair")
        request.assert_called_once()
        self.assertEqual(request.call_args.args, ("GET", "/was/v1/export/vulns/status"))
        report = b'<Report><ReportItem pluginName="Exemplo"><cve>CVE-2026-12345</cve><cve>CVE-2026-54321</cve></ReportItem></Report>'
        self.assertEqual(reported_cves("Tenable Scan", report)[("tenable", "Exemplo")], ["CVE-2026-12345", "CVE-2026-54321"])
