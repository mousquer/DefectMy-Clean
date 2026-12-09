from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings
from redis.exceptions import ConnectionError

from . import host_scheduler, host_views


class HostMonitorTests(SimpleTestCase):
    def test_cpu_delta_and_memory_available(self):
        with TemporaryDirectory() as directory, patch.object(host_views, "PROC", Path(directory)):
            (Path(directory) / "stat").write_text("cpu  21 1 6 140 5 1 1 1 500 30\n", encoding="ascii")
            self.assertEqual(host_views.cpu_sample(), (176, 145))
            (Path(directory) / "meminfo").write_text(
                "MemTotal:   4000 kB\nMemFree:   500 kB\nMemAvailable:\t1000 kB\n", encoding="ascii",
            )
            self.assertEqual(host_views.memory_usage(), {"used": 3072000, "total": 4096000, "percent": 75.0})
        with (
            patch.object(host_views, "sleep"),
            patch.object(host_views, "cpu_sample", side_effect=[(176, 145), (276, 220)]),
        ):
            self.assertEqual(host_views.cpu_usage(), 25.0)

    @override_settings(ZENVI_HOST_MONITORING=True)
    def test_unreachable_services_and_initializer_exit_code_have_distinct_states(self):
        with (
            patch.object(host_views, "tcp_probe", side_effect=OSError),
            patch.object(host_views, "nginx_probe", return_value=True),
            patch.object(host_views, "broker_probe", return_value=True),
            patch.object(host_views, "worker_probe", return_value=False),
            patch.object(host_views, "service_signals", return_value=("0", "running")) as signals,
        ):
            states = {row["key"]: row for row in host_views.service_statuses()}
            self.assertEqual(states["caddy"]["state"], "error")
            self.assertEqual(states["uwsgi"]["state"], "ok")
            self.assertEqual(states["celerybeat"]["state"], "ok")
            self.assertEqual(states["initializer"]["label"], "Concluído · código 0")
            signals.side_effect = ConnectionError("Endpoint interno fora do ar")
            states = {row["key"]: row for row in host_views.service_statuses()}
            self.assertEqual(states["celerybeat"]["state"], "unknown")
            self.assertEqual(states["initializer"]["state"], "unknown")
        self.assertEqual(host_views.initializer_signal("2")["state"], "error")

    def test_beat_reports_independently_of_the_worker_without_changing_due_tasks(self):
        scheduler = host_scheduler.HostBeatScheduler.__new__(host_scheduler.HostBeatScheduler)
        with (
            patch.object(host_scheduler.PersistentScheduler, "tick", side_effect=[120.0, 0.0, 12.0]),
            patch.object(host_scheduler, "monotonic", side_effect=[20.0, 21.0, 32.0]),
            patch.object(host_scheduler, "report") as report,
        ):
            self.assertEqual(scheduler.tick(), 10)
            self.assertEqual(scheduler.tick(), 0)
            self.assertEqual(scheduler.tick(), 10)
        self.assertEqual(report.call_count, 2)
        report.assert_called_with("beat", "running", expires=35)
