from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.models import Product, Product_Type

from .gitlab_batches import new_batch_progress, run_slice
from .models import Asset, Connection, Membership, Squad
from .providers import HttpIntegrationError
from .tasks import advance_gitlab_sync, synchronize_connections

STATE = Connection.SyncState


@override_settings(SECRET_KEY="test-gitlab-batches")
class GitLabBatchTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user("scale-admin")
        cls.dev = get_user_model().objects.create_user("scale-dev")
        cls.squad = Squad.objects.create(name="Squad de teste")
        Membership.objects.create(user=cls.admin, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.dev, role=Membership.Role.DEV).squads.add(cls.squad)
        cls.connection = Connection.objects.create(name="gitlab-scale", provider="gitlab", options={"groups": ["demo"]})
        cls.product_type = Product_Type.objects.create(name="Project fixture")

    def old_asset(self):
        product = Product.objects.create(name="Repo antigo", prod_type=self.product_type, description="Teste")
        return Asset.objects.create(product=product, connection=self.connection, gitlab_id=990, gitlab_path="demo/unseen/old")

    def start(self):
        token = uuid4()
        Connection.objects.filter(pk=self.connection.pk).update(
            sync_state=STATE.QUEUED, sync_state_at=timezone.now(), sync_token=token,
            sync_progress=new_batch_progress(self.connection, self.admin.pk),
        )
        return token

    @staticmethod
    def project(identifier, path):
        return {"id": identifier, "path_with_namespace": path, "default_branch": "main"}

    def test_batches_resume_from_page_and_finish_without_reprocessing_projects(self):
        old = self.old_asset()
        token = self.start()
        calls = []

        def get(path, **opts):
            page = opts["params"]["page"]
            calls.append((path, page))
            if path.endswith("/descendant_groups"):
                return [{"full_path": "demo/extra"}], {"X-Next-Page": ""}
            if "demo%2Fextra" in path:
                return [self.project(44, "demo/extra/new")], {"X-Next-Page": ""}
            if page == 1:
                return [self.project(42, "demo/team/one")], {"X-Next-Page": "2"}
            return [self.project(42, "demo/team/one"), self.project(43, "demo/team/two")], {"X-Next-Page": ""}

        with patch("zenvi.gitlab_batches.GitLab", return_value=SimpleNamespace(json=get)), patch(
            "zenvi.gitlab_batches.INVENTORY_STEPS", 1,
        ), patch("zenvi.gitlab_batches.DETAIL_STEPS", 1), patch(
            "zenvi.gitlab_batches.sync_gitlab_project", return_value=[],
        ) as enrich:
            advance_gitlab_sync()
            self.connection.refresh_from_db()
            self.assertEqual(self.connection.sync_progress["discovered"], 1)
            self.assertEqual(self.connection.sync_progress["items"][0][2], 2)
            old.refresh_from_db()
            self.assertTrue(old.discoverable)
            for _ in range(8):
                run_slice(self.connection.pk, token)

        self.connection.refresh_from_db()
        self.assertEqual(self.connection.sync_state, STATE.SUCCESS)
        self.assertEqual(self.connection.sync_progress["discovered"], 3)
        self.assertEqual(self.connection.sync_progress["processed"], 3)
        self.assertEqual([call.args[3].gitlab_id for call in enrich.call_args_list], [42, 43, 44])
        self.assertEqual([page for endpoint, page in calls if endpoint.endswith("/demo/projects")], [1, 2])
        old.refresh_from_db()
        self.assertFalse(old.discoverable)

    def test_rate_limit_retains_cursor_and_failed_inventory_preserves_unseen_projects(self):
        old = self.old_asset()
        token = self.start()
        calls = []

        def get(path, **opts):
            page = opts["params"]["page"]
            calls.append(page)
            if path.endswith("/descendant_groups"):
                return [], {}
            if page == 1:
                return [self.project(42, "demo/team/one")], {"X-Next-Page": "2"}
            if calls.count(2) == 1:
                raise HttpIntegrationError(429, "90")
            raise HttpIntegrationError(403)

        with patch("zenvi.gitlab_batches.GitLab", return_value=SimpleNamespace(json=get)), patch(
            "zenvi.gitlab_batches.sync_gitlab_project", return_value=[],
        ):
            run_slice(self.connection.pk, token)
            self.connection.refresh_from_db()
            self.assertEqual(self.connection.sync_state, STATE.RUNNING)
            self.assertIn("429", self.connection.sync_progress["notice"])
            self.assertEqual(self.connection.sync_progress["items"][0][2], 2)
            run_slice(self.connection.pk, token)
            self.assertEqual(calls, [1, 2])
            progress = self.connection.sync_progress
            progress["defer_until"] = (timezone.now() - timedelta(seconds=1)).isoformat()
            Connection.objects.filter(pk=self.connection.pk).update(sync_progress=progress)
            run_slice(self.connection.pk, token)
            run_slice(self.connection.pk, token)

        self.connection.refresh_from_db()
        old.refresh_from_db()
        self.assertTrue(old.discoverable)
        self.assertEqual(self.connection.sync_state, STATE.PARTIAL)
        self.assertEqual(self.connection.sync_progress["inventory_issues"], 1)
        self.assertIn("403", self.connection.last_error)
        self.client.force_login(self.admin)
        page = self.client.get(reverse("zenvi:connection_sync_details", args=[self.connection.pk]))
        self.assertContains(page, "Concluída com pendências")
        self.assertContains(page, "A descoberta ficou incompleta")
        self.client.force_login(self.dev)
        self.assertEqual(self.client.get(reverse("zenvi:connection_sync_details", args=[self.connection.pk])).status_code, 403)

    def test_non_gitlab_job_still_uses_the_regular_worker(self):
        token = uuid4()
        connection = Connection.objects.create(
            name="test-tenable", provider="tenable", sync_state=STATE.QUEUED, sync_token=token, sync_state_at=timezone.now(),
        )
        with patch("zenvi.integration_sync.run_sync") as handler:
            synchronize_connections(self.admin.pk, [connection.pk], job_token=str(token))
        handler.assert_called_once_with(self.admin, ids=[connection.pk], job_token=str(token))

    def test_worker_loss_retains_inflight_checkpoint_then_cancellation_settles(self):
        token = self.start()
        self.connection.refresh_from_db()
        progress = self.connection.sync_progress
        progress.update(initialized=True, in_flight=True, items=[["group", "demo", 3]], step="demo · página 3")
        Connection.objects.filter(pk=self.connection.pk).update(sync_state=STATE.RUNNING, sync_progress=progress)
        run_slice(self.connection.pk, token)
        self.connection.refresh_from_db()
        self.assertEqual(self.connection.sync_progress["items"][0][2], 3)
        self.assertIn("worker parou", self.connection.sync_progress["notice"])
        Connection.objects.filter(pk=self.connection.pk).update(sync_state=STATE.STOPPING)
        run_slice(self.connection.pk, token)
        self.connection.refresh_from_db()
        self.assertEqual(self.connection.sync_state, STATE.CANCELLED)

    def test_large_inventory_counts_groups_and_pages_the_selected_namespace(self):
        products = Product.objects.bulk_create([
            Product(name=f"Scale fixture {number}", description="Teste", prod_type=self.product_type) for number in range(4166)
        ])
        Asset.objects.bulk_create([
            Asset(product=product, squad=self.squad, connection=self.connection, gitlab_id=1000 + number,
                  gitlab_path=f"demo/{'same' if number < 80 else 'other'}/repo-{number:03}")
            for number, product in enumerate(products)
        ])
        self.old_asset()
        self.client.force_login(self.dev)
        url = reverse("zenvi:inventory")
        page = self.client.get(url)
        self.assertEqual(page.context["repository_total"], 4166)
        self.assertEqual(page.context["namespace_total"], 3)
        self.assertContains(page, "demo/same")
        self.assertNotContains(page, "demo/unseen")
        self.assertNotContains(page, "repo-000")
        group = self.client.get(url, {"group": "demo/same", "connection": self.connection.pk})
        self.assertEqual(group.context["repository_total"], 80)
        self.assertEqual(len(group.context["page"]), 50)
        self.assertContains(group, "repo-000")
        second = self.client.get(url, {"group": "demo/same", "connection": self.connection.pk, "page": 2})
        self.assertContains(second, "repo-079")
        self.assertNotContains(second, "repo-080")
