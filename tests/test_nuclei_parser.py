import json
import tempfile
import unittest
from pathlib import Path

from src.parsers.nuclei_parser import parse_nuclei_json
from src.loaders import load_nuclei_findings


class TestNucleiParser(unittest.TestCase):

    def test_nuclei_parser(self):

        findings = parse_nuclei_json(
            "input/nuclei_results.json"
        )

        self.assertEqual(
            len(findings),
            3
        )

        self.assertEqual(
            findings[0]["tool"],
            "Nuclei"
        )

        self.assertEqual(
            findings[0]["host"],
            "192.168.1.10"
        )

        self.assertEqual(
            findings[0]["port"],
            22
        )

    def test_large_jsonl_report_is_parsed_record_by_record(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "large-report.jsonl"

            with report_path.open("w", encoding="utf-8") as report:
                for index in range(1200):
                    report.write(json.dumps({
                        "template-id": f"template-{index}",
                        "matched-at": f"https://192.0.2.{index % 250 + 1}/",
                        "info": {"name": f"Finding {index}"}
                    }) + "\n")

            findings = parse_nuclei_json(report_path)

        self.assertEqual(len(findings), 1200)
        self.assertEqual(findings[0]["template-id"], "template-0")
        self.assertEqual(findings[-1]["template-id"], "template-1199")


class TestNucleiLoader(unittest.TestCase):

    def test_nuclei_loader(self):

        findings = load_nuclei_findings(
            "input/nuclei_results.json"
        )

        self.assertEqual(
            len(findings),
            3
        )


if __name__ == "__main__":
    unittest.main()