import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

from django.test import SimpleTestCase

from .gitlab_evidence import compare_consecutive, parse_evidence, repository_evidence


def report(kind, rows, *, status="success", version="1"):
    return json.dumps({
        "scan": {"type": kind, "status": status, "scanner": {"id": "sample-scanner", "version": version}},
        "vulnerabilities": rows,
    }).encode()


class GitLabEvidenceTests(SimpleTestCase):
    def test_only_adjacent_complete_reports_from_a_compatible_scanner_are_compared(self):
        low = parse_evidence(report("sast", [{"id": "only-in-first"}]), "sast", "sast")
        changed = parse_evidence(report("sast", [{"id": "new-finding"}]), "sast", "sast")
        gap = parse_evidence(b'{"vulnerabilities":[]}', "sast", "sast")
        clear = parse_evidence(report("sast", []), "sast", "sast")
        rows = [
            {"sha": "a", "parents": [], "reports": {"sast": low}},
            {"sha": "b", "parents": ["a"], "reports": {"sast": changed}},
            {"sha": "c", "parents": ["b"], "reports": {"sast": gap}},
            {"sha": "d", "parents": ["c"], "reports": {"sast": clear}},
        ]
        compare_consecutive(rows)
        self.assertEqual((changed.first, changed.persistent, changed.absent), (1, 0, 1))
        self.assertIsNone(gap.absent)
        self.assertIsNone(clear.absent)
        updated = parse_evidence(report("sast", [], version="2"), "sast", "sast")
        compare_consecutive([rows[1], {"sha": "z", "parents": ["b"], "reports": {"sast": updated}}])
        self.assertIsNone(updated.absent)
        incomplete = parse_evidence(report("sast", [], status="failed"), "sast", "sast")
        self.assertIsNone(incomplete.total)

    def test_sca_continuity_and_no_secret_content_in_evidence(self):
        def dependency(tool_id, version):
            return [{
                "id": tool_id,
                "identifiers": [{"value": "CVE-2025-12345"}],
                "location": {"file": "poetry.lock", "dependency": {"package": {"name": "sample"}, "version": version}},
            }]

        previous = parse_evidence(report("dependency_scanning", dependency("native-a", "1")), "sca", "dependency_scanning")
        latest = parse_evidence(report("dependency_scanning", dependency("native-b", "2")), "sca", "dependency_scanning")
        self.assertEqual(previous.identities, latest.identities)
        hidden = "mock-value-that-must-never-appear"
        secret = parse_evidence(report("secret_detection", [{"id": hidden, "description": hidden}]), "secret", "secret_detection")
        self.assertEqual(secret.total, 1)
        self.assertNotIn(hidden, repr(secret))

    def test_branches_without_pipelines_and_security_gate_on_the_linked_mr(self):
        newest, missing, oldest = ("c" * 40, "b" * 40, "a" * 40)
        options = {"groups": ["org"], "security_gate_job": "SecurityGate", "reports": [{
            "parser": "GitLab Dependency Scanning Report", "job": "dependencies", "path": "deps.json",
        }]}
        asset = SimpleNamespace(gitlab_id=17, gitlab_path="org/project", connection=SimpleNamespace(options=options),
                                scanfeed_set=Mock())
        asset.scanfeed_set.filter.return_value.order_by.return_value.values_list.return_value = []
        api = "/api/v4/projects/17"

        def json_call(path, **kwargs):
            if path == api:
                return {"path_with_namespace": "org/project"}, {}
            if path == f"{api}/repository/branches/main":
                return {"name": "main"}, {}
            if path == f"{api}/repository/commits":
                self.assertEqual(kwargs["params"]["first_parent"], "true")
                return [
                    {"id": newest, "parent_ids": [missing]}, {"id": missing, "parent_ids": [oldest]},
                    {"id": oldest, "parent_ids": []},
                ], {}
            if path == f"{api}/pipelines":
                sha = kwargs["params"]["sha"]
                return ([] if sha == missing else [{"id": 5 if sha == newest else 3, "ref": "main",
                                                    "sha": sha, "status": "success"}]), {}
            if path == f"{api}/merge_requests/42":
                return {"iid": 42, "sha": newest, "state": "opened", "head_pipeline": {"id": 7, "sha": newest, "status": "failed"},
                        "detailed_merge_status": "ci_must_pass"}, {}
            if path == f"{api}/merge_requests/42/pipelines":
                return [{"id": 7, "sha": newest}], {}
            if path == f"{api}/pipelines/7/jobs":
                return [
                    {"id": 8, "name": "SecurityGate", "status": "failed", "allow_failure": False},
                    {"id": 7, "name": "dependencies", "status": "skipped"},
                ], {}
            if path == f"{api}/pipelines/3/jobs" or path == f"{api}/pipelines/5/jobs":
                return [{"id": 3, "name": "dependencies", "status": "success"}], {}
            self.fail(f"Caminho inesperado: {path}")

        with patch("zenvi.gitlab_evidence.GitLab") as constructor:
            client = constructor.return_value
            client.json.side_effect = json_call
            client.artifact.return_value = report("dependency_scanning", [])
            evidence = repository_evidence(asset, "main", 42)
            self.assertEqual(client.artifact.call_count, 2)
        self.assertEqual(evidence["rows"][1]["pipeline_label"], "Nenhuma pipeline visível")
        self.assertIsNone(evidence["rows"][0]["reports"]["sca"].absent)
        self.assertEqual(evidence["mr"]["gate"], "Falhou")
        self.assertFalse(evidence["mr"]["allowed"])
        self.assertEqual(evidence["mr"]["reports"]["sca"].status, "Ignorada")
        self.assertIn("exige", evidence["mr"]["merge_status"])
