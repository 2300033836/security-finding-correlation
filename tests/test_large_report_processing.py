import unittest
from unittest.mock import patch

from src.correlate import find_correlations
from src.find_duplicates import (
    find_duplicate_pairs,
    merge_duplicate_findings,
)


def finding(finding_id, host="192.0.2.1", port=443):
    return {
        "finding_id": finding_id,
        "title": finding_id,
        "description": "Finding description",
        "source_tool": "Scanner",
        "severity": "high",
        "host": host,
        "port": port,
    }


class TestLargeReportProcessing(unittest.TestCase):
    def test_duplicate_matching_only_compares_findings_at_same_location(self):
        findings = [
            finding(f"F{index}", host=f"192.0.2.{index}", port=443)
            for index in range(250)
        ]

        with patch(
            "src.find_duplicates.are_duplicates",
            return_value=(False, 0.0)
        ) as compare:
            self.assertEqual(find_duplicate_pairs(findings), [])

        compare.assert_not_called()

    def test_duplicate_pair_results_are_reused_during_merge(self):
        findings = [
            finding("F001"),
            finding("F002"),
            finding("F003", host="192.0.2.2"),
            finding("F004", host="unknown", port=None),
        ]
        pairs = [{
            "finding1": "F001",
            "finding2": "F002",
            "similarity": 0.9,
        }]

        with patch("src.find_duplicates.are_duplicates") as compare:
            merged = merge_duplicate_findings(findings, pairs)

        compare.assert_not_called()
        self.assertEqual(
            [item["finding_id"] for item in merged],
            ["F001", "F003", "F004"]
        )

    def test_correlations_only_compare_findings_at_same_location(self):
        findings = [
            finding(f"F{index}", host=f"192.0.2.{index}", port=443)
            for index in range(250)
        ]

        with patch(
            "src.correlate.are_correlated",
            return_value=False
        ) as compare:
            self.assertEqual(find_correlations(findings), [])

        compare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
