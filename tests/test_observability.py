"""Trace privacy and retrieval accounting, with no external services."""

import json
import unittest

from observability import Trace
from observability.retrieval_eval import latency_summary, measure_case, score_references
from observability.tracing import FIELDS, fingerprint


class TraceTests(unittest.TestCase):
    def test_success_allowlist_and_sensitive_values(self) -> None:
        secret = "password=SECRET user@example.com Bearer TOKEN powershell -enc PAYLOAD"
        trace = Trace({"corpus_version": secret, "prompt": secret})
        with self.assertLogs("soc_assistant.trace", level="INFO") as logs, trace.stage("retrieval"):
            trace.set_references(
                [
                    ("attack", "T1059.001", secret),
                    ("attack", secret, "v1"),
                    ("sigma", secret, "v1"),
                    ("unknown", secret, "v1"),
                    ("sigma", "00000000-0000-4000-8000-000000000001", "v1"),
                ]
            )
        event = json.loads(logs.records[0].getMessage())
        self.assertEqual(set(event), FIELDS)
        self.assertEqual(event["status"], "ok")
        self.assertEqual(len(event["references"]), 2)
        self.assertEqual(event["versions"], {"corpus_version": fingerprint(secret)})
        self.assertNotIn("SECRET", str(logs.output))
        self.assertIsNone(logs.records[0].exc_info)
        self.assertGreaterEqual(event["duration_ms"], 0)

    def test_failure_and_timeout_never_echo_exception(self) -> None:
        for exception, code in [
            (RuntimeError("SECRET"), "execution_error"),
            (TimeoutError("SECRET"), "timeout"),
        ]:
            with self.subTest(code=code):
                trace = Trace({})
                with (
                    self.assertLogs("soc_assistant.trace", level="INFO") as logs,
                    self.assertRaises(type(exception)),
                    trace.stage("analyze"),
                ):
                    raise exception
                event = json.loads(logs.records[0].getMessage())
                self.assertEqual(event["status"], "error")
                self.assertEqual(event["error_code"], code)
                self.assertNotIn("SECRET", str(logs.output))

    def test_correlation_and_request_isolation(self) -> None:
        first, second = Trace({}), Trace({})
        with self.assertLogs("soc_assistant.trace", level="INFO") as logs:
            with first.stage("query_build"):
                pass
            with first.stage("retrieval"):
                pass
        events = [json.loads(row.getMessage()) for row in logs.records]
        self.assertEqual(events[0]["correlation_id"], events[1]["correlation_id"])
        self.assertEqual(events[0]["alert_id"], events[1]["alert_id"])
        self.assertNotEqual(first.correlation_id, second.correlation_id)
        self.assertNotEqual(first.alert_id, second.alert_id)


class RetrievalEvaluationTests(unittest.TestCase):
    def test_unjudged_and_empty_are_not_zero_recall(self) -> None:
        self.assertIsNone(score_references(None, ["attack:T1059.001@20.0"])["recall"])
        self.assertIsNone(score_references(set(), ["attack:T1059.001@20.0"])["recall"])

    def test_deduplication_and_top_k(self) -> None:
        rows = measure_case("case", lambda k: ["a", "a", "b"], {"a", "b"}, top_k=2, repetitions=1)
        self.assertEqual(rows[0]["scoring"]["matched"], 1)
        self.assertEqual(rows[0]["scoring"]["expected"], 2)
        self.assertEqual(rows[0]["scoring"]["recall"], 0.5)

    def test_failures_and_empty_results_remain_visible(self) -> None:
        def failed(k: int) -> list[str]:
            raise RuntimeError("SECRET")

        rows = measure_case("bad", failed, {"a"}, repetitions=2)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["status"] == "execution_error" for row in rows))
        self.assertIsNone(latency_summary(rows)["p95_ms"])
        self.assertNotIn("SECRET", json.dumps(rows))
        empty = measure_case("empty", lambda k: [], {"a"}, repetitions=1)[0]
        self.assertTrue(empty["empty_result"])
        self.assertEqual(empty["scoring"]["recall"], 0)

    def test_nearest_rank_and_success_denominator(self) -> None:
        summary = latency_summary(
            [
                {"status": "ok", "duration_ms": 1},
                {"status": "ok", "duration_ms": 3},
                {"status": "timeout", "duration_ms": 100},
            ]
        )
        self.assertEqual(summary, {"n": 2, "failed": 1, "median_ms": 2, "p95_ms": 3})


if __name__ == "__main__":
    unittest.main()
