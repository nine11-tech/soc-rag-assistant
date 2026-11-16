"""Readiness checks preserve missing inputs and follow the gold hash convention."""

import json
import tempfile
import unittest
from pathlib import Path

from scripts.retrieval_preflight import digest, inspect


class PreflightTests(unittest.TestCase):
    def test_missing_case_is_kept_and_lf_hash_matches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            benchmark = root / "data/benchmark"
            benchmark.mkdir(parents=True)
            alert = benchmark / "alert.json"
            alert.write_bytes(b'{\r\n  "Event": {}\r\n}\r\n')
            checksum = digest(alert)
            alert.write_bytes(alert.read_bytes().replace(b"\r\n", b"\n"))
            self.assertEqual(digest(alert), checksum)
            (benchmark / "manifest.csv").write_text(
                "id,alert_file,context_file,reference_file\n"
                "BM-001,data/benchmark/alert.json,missing.json,missing.md\n"
                "BM-002,absent.json,missing.json,missing.md\n",
                encoding="utf-8",
            )
            (benchmark / "gold-v1.jsonl").write_text(
                json.dumps({"case_id": "BM-001", "alert_sha256": checksum}) + "\nnull\n",
                encoding="utf-8",
            )
            result = inspect(root)
            self.assertEqual(len(result["cases"]), 2)
            self.assertNotIn("alert_hash_mismatch", result["cases"][0]["input_errors"])
            self.assertIn("missing_gold", result["cases"][1]["input_errors"])
            self.assertIn("missing_alert_file", result["cases"][1]["input_errors"])
            self.assertEqual(result["counts"]["attempted"], 0)
            self.assertEqual(result["gold_errors"][0]["error"], "invalid_gold_record")
            self.assertIsNone(result["cases"][0]["recall_at_5"])
            self.assertIn("local_index_missing", result["cases"][0]["blockers"])
            self.assertNotIn("real_chroma_retriever_not_integrated", result["cases"][0]["blockers"])
            (root / "data/index").mkdir(parents=True)
            self.assertIn("local_index_missing", inspect(root)["cases"][0]["blockers"])
            (root / "data/index/ACTIVE.json").write_text("{}", encoding="utf-8")
            self.assertNotIn("local_index_missing", inspect(root)["cases"][0]["blockers"])


if __name__ == "__main__":
    unittest.main()
