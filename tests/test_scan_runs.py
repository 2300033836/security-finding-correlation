import json
import unittest
from unittest.mock import Mock, patch

from database.scan_runs import (
    get_latest_duplicate_pairs_for_user,
    save_scan_run,
    update_duplicate_review,
)


class TestScanRunPersistence(unittest.TestCase):
    @patch("database.scan_runs.ensure_scan_runs_table")
    @patch("database.scan_runs.get_connection")
    def test_saves_run_snapshot_scoped_to_user(self, get_connection, ensure_table):
        cursor = Mock()
        cursor.lastrowid = 23
        connection = Mock()
        connection.cursor.return_value = cursor
        get_connection.return_value = connection
        result = {
            "original_count": 3,
            "duplicate_pairs": [{"finding1": "F001", "finding2": "F002"}],
            "merged_findings": [
                {
                    "finding_id": "F001",
                    "source_tools": ["Nmap", "Nuclei"],
                    "title": "Open SSH"
                },
                {
                    "finding_id": "F003",
                    "source_tool": "Semgrep",
                    "title": "SQL Injection"
                }
            ],
            "correlations": [
                {"finding1": "F001", "finding2": "F003", "reason": "Same host"}
            ]
        }

        run_id = save_scan_run(17, result)

        self.assertEqual(run_id, 23)
        ensure_table.assert_called_once_with()
        connection.commit.assert_called_once_with()
        self.assertTrue(connection.close.called)
        params = cursor.execute.call_args.args[1]
        self.assertEqual(params[0], 17)
        self.assertEqual(json.loads(params[1]), result["merged_findings"])
        self.assertEqual(json.loads(params[2]), [{
            "finding1": "F001",
            "finding2": "F002",
            "review_status": "pending"
        }])
        self.assertEqual(json.loads(params[3]), result["correlations"])
        self.assertEqual(json.loads(params[4]), {
            "original_findings": 3,
            "duplicate_matches": 1,
            "consolidated_findings": 2,
            "correlations": 1
        })
        self.assertEqual(json.loads(params[5]), ["Nmap", "Nuclei", "Semgrep"])

    @patch("database.scan_runs.ensure_scan_runs_table")
    @patch("database.scan_runs.get_connection")
    def test_latest_duplicate_pairs_include_the_scan_id(
        self,
        get_connection,
        ensure_table
    ):
        cursor = Mock()
        cursor.fetchone.return_value = {
            "id": 31,
            "duplicate_pairs_json": json.dumps([{
                "finding1": "F001",
                "finding2": "F002",
                "review_status": "pending"
            }])
        }
        connection = Mock()
        connection.cursor.return_value = cursor
        get_connection.return_value = connection

        pairs = get_latest_duplicate_pairs_for_user(17)

        self.assertEqual(pairs[0]["scan_run_id"], 31)
        self.assertEqual(pairs[0]["finding1"], "F001")
        cursor.execute.assert_called_once()
        self.assertEqual(cursor.execute.call_args.args[1], (17,))
        ensure_table.assert_called_once_with()

    @patch("database.scan_runs.ensure_scan_runs_table")
    @patch("database.scan_runs.get_connection")
    def test_duplicate_review_is_persisted_for_the_owning_user(
        self,
        get_connection,
        ensure_table
    ):
        pairs = [{
            "finding1": "F001",
            "finding2": "F002",
            "review_status": "pending"
        }]
        cursor = Mock()
        cursor.fetchone.return_value = (json.dumps(pairs),)
        connection = Mock()
        connection.cursor.return_value = cursor
        get_connection.return_value = connection

        updated = update_duplicate_review(
            31,
            17,
            "F002",
            "F001",
            "not_duplicate"
        )

        self.assertTrue(updated)
        connection.commit.assert_called_once_with()
        self.assertEqual(cursor.execute.call_args.args[1][1], 31)
        self.assertEqual(cursor.execute.call_args.args[1][2], 17)
        saved_pairs = json.loads(cursor.execute.call_args.args[1][0])
        self.assertEqual(saved_pairs[0]["review_status"], "not_duplicate")
        self.assertIsNotNone(saved_pairs[0]["reviewed_at"])
        ensure_table.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
