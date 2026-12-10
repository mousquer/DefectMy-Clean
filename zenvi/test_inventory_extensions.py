from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.models import Product, Product_Type

from .code_search import Match, SearchResult
from .cve_catalog import refresh_catalog
from .models import Asset, Connection, CveRecord, Membership, ScanFeed, Squad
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
