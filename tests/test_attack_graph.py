"""Tests for the Attack Surface Graph add-on.

Run from the project root:
    python -m unittest tests.test_attack_graph -v

These tests only call build_graph(); they do not touch MySQL.
"""
import unittest
from unittest.mock import patch

from src.attack_graph import build_graph, filter_scan_for_tool
from src.app import app


FINDINGS = [
    {"finding_id": "F001", "source_tool": "Nmap, Nuclei", "title": "Open SSH Port", "severity": "medium", "host": "192.168.1.10", "port": 22},
    {"finding_id": "F002", "source_tool": "Nmap", "title": "Open HTTP Port", "severity": "medium", "host": "192.168.1.10", "port": 80},
    {"finding_id": "F003", "source_tool": "Nmap", "title": "Open HTTPS Port", "severity": "medium", "host": "192.168.1.20", "port": 443},
    {"finding_id": "F005", "source_tool": "Nuclei, Semgrep", "title": "SQL Injection", "severity": "high", "host": "192.168.1.10", "port": 8080},
    {"finding_id": "F006", "source_tool": "Nuclei", "title": "Missing Security Headers", "severity": "low", "host": "192.168.1.20", "port": 80},
    {"finding_id": "F008", "source_tool": "Semgrep", "title": "python.xss", "severity": "medium", "host": "192.168.1.10", "port": 8080},
]
CORRELATIONS = [{"finding1_id": "F005", "finding2_id": "F008", "reason": "Same host and port"}]


class TestBuildGraph(unittest.TestCase):

    def setUp(self):
        self.graph = build_graph(FINDINGS, CORRELATIONS)

    def test_findings_grouped_by_host(self):
        hosts = {h["host"]: h["findings"] for h in self.graph["hosts"]}
        self.assertEqual(set(hosts["192.168.1.10"]), {"F001", "F002", "F005", "F008"})
        self.assertEqual(set(hosts["192.168.1.20"]), {"F003", "F006"})

    def test_summary(self):
        s = self.graph["summary"]
        self.assertEqual((s["hosts"], s["findings"], s["correlations"]), (2, 6, 1))
        self.assertEqual(s["most_exposed_host"], "192.168.1.10")
        self.assertEqual(s["confirmed_by_multiple_tools"], 2)

    def test_tools_split_from_merged_value(self):
        f001 = next(f for f in self.graph["findings"] if f["id"] == "F001")
        self.assertEqual(f001["tools"], ["Nmap", "Nuclei"])

    def test_correlation_link_kept(self):
        self.assertEqual(self.graph["correlations"][0]["source"], "F005")
        self.assertEqual(self.graph["correlations"][0]["target"], "F008")

    def test_links_to_unknown_findings_are_ignored(self):
        graph = build_graph(FINDINGS, [{"finding1_id": "F005", "finding2_id": "F999", "reason": "x"}])
        self.assertEqual(graph["correlations"], [])

    def test_severity_and_missing_values(self):
        graph = build_graph([{"finding_id": "X1", "severity": "Informational", "host": None, "port": ""}], [])
        node = graph["findings"][0]
        self.assertEqual((node["severity"], node["host"], node["port"]), ("info", "unknown", None))

    def test_empty_input(self):
        graph = build_graph([], [])
        self.assertEqual(graph["summary"]["findings"], 0)
        self.assertIsNone(graph["summary"]["most_exposed_host"])

    def test_input_is_not_modified(self):
        before = [dict(f) for f in FINDINGS]
        build_graph(FINDINGS, CORRELATIONS)
        self.assertEqual(FINDINGS, before)

    def test_tool_filter_keeps_only_matching_findings_and_links(self):
        findings = [
            {
                "finding_id": "F001",
                "source_tools": ["Nmap", "Nuclei"],
                "host": "192.168.1.10",
                "port": 22,
            },
            {
                "finding_id": "F002",
                "source_tool": "Semgrep",
                "host": "192.168.1.10",
                "port": 443,
            },
        ]
        correlations = [
            {"finding1": "F001", "finding2": "F002", "reason": "shared host"},
            {"finding1": "F001", "finding2": "F001", "reason": "self"},
        ]

        selected, links = filter_scan_for_tool(findings, correlations, "nmap")

        self.assertEqual([finding["finding_id"] for finding in selected], ["F001"])
        self.assertEqual(links, [])


class TestAttackGraphRoutes(unittest.TestCase):
    def setUp(self):
        self.original_testing = app.config["TESTING"]
        self.original_secret = app.config["SECRET_KEY"]
        app.config.update(TESTING=True, SECRET_KEY="graph-test-secret")
        self.client = app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 17

    def tearDown(self):
        app.config.update(
            TESTING=self.original_testing,
            SECRET_KEY=self.original_secret
        )

    @patch("src.attack_graph.get_scan_run_for_user")
    @patch("src.attack_graph.list_scan_runs_for_user")
    def test_graph_uses_selected_run_and_tool(self, list_runs, get_run):
        list_runs.return_value = [{"id": 8, "tools": ["Nmap", "Semgrep"]}]
        get_run.return_value = {
            "id": 8,
            "created_at": "2026-12-22 10:00:00",
            "tools": ["Nmap", "Semgrep"],
            "findings": [
                {
                    "finding_id": "F001",
                    "source_tools": ["Nmap"],
                    "title": "Open SSH",
                    "severity": "medium",
                    "host": "192.0.2.1",
                    "port": 22,
                },
                {
                    "finding_id": "F002",
                    "source_tools": ["Semgrep"],
                    "title": "SQL Injection",
                    "severity": "high",
                    "host": "192.0.2.1",
                    "port": 443,
                },
            ],
            "correlations": [
                {"finding1": "F001", "finding2": "F002", "reason": "Same host"}
            ],
        }

        response = self.client.get("/attack-graph?run_id=8&tool=Nmap")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["run_id"], 8)
        self.assertEqual(payload["tool"], "Nmap")
        self.assertEqual([finding["id"] for finding in payload["findings"]], ["F001"])
        self.assertEqual(payload["correlations"], [])
        list_runs.assert_called_once_with(17)
        get_run.assert_called_once_with(8, 17)


if __name__ == "__main__":
    unittest.main()
