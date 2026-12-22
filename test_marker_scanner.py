import json
import subprocess
import sys
import unittest
from pathlib import Path

from marker_scanner import ScannerConfig, classify, classify_batch

CFG = ScannerConfig.from_mapping({
    "trusted_author_ids": ["creator-001"],
    "agent_aliases": {"worker.alpha": "worker-alpha", "worker.beta": "worker-beta"},
    "guardrail_aliases": ["stop", "hold"],
})


class MarkerScannerTests(unittest.TestCase):
    def classify(self, text, **extra):
        return classify({"author_id": "creator-001", "text": text, "signed_agent": False, **extra}, CFG)

    def test_addressed_request_is_signal_not_authorization(self):
        result = self.classify("!worker.alpha please inspect the test report")
        self.assertEqual(result["classification"], "addressed_work_signal")
        self.assertTrue(result["work_signal"])
        self.assertFalse(result["action_authorized"])

    def test_alias_casefold_and_punctuation_boundary(self):
        self.assertTrue(self.classify("!WORKER.BETA: check this")["work_signal"])
        self.assertTrue(self.classify("!worker.alpha, inspect this")["work_signal"])
        self.assertTrue(self.classify("!worker.alpha! inspect this")["work_signal"])

    def test_bare_alias_and_punctuation_are_not_signals(self):
        for text in ("!worker.alpha", "  !worker.beta!", "!worker.alpha ..."):
            self.assertFalse(self.classify(text)["work_signal"], text)

    def test_url_only_is_not_substantive_and_url_guardrail_is_ignored(self):
        self.assertFalse(self.classify("!worker.alpha https://example.test/x")["work_signal"])
        self.assertFalse(self.classify("!worker.alpha www.example.test")["work_signal"])
        self.assertEqual(self.classify("!worker.alpha see https://example.test/!stop")["classification"],
                         "addressed_work_signal")

    def test_lookalike_and_trailing_dot_are_not_matched(self):
        for text in ("!worker.alphabeta do a thing", "!worker.alpha.more do a thing", "!worker.alpha-extra do a thing"):
            self.assertEqual(self.classify(text)["classification"], "no_marker", text)

    def test_registered_longer_hyphen_alias_matches_exactly(self):
        config = ScannerConfig.from_mapping({"trusted_author_ids": ["creator-001"],
                                             "agent_aliases": {"worker.alpha-extra": "worker-long"}})
        result = classify({"author_id": "creator-001", "signed_agent": False,
                           "text": "!worker.alpha-extra inspect"}, config)
        self.assertEqual(result["agent"], "worker-long")
        self.assertTrue(result["work_signal"])

    def test_trailing_dot_is_punctuation_boundary(self):
        self.assertTrue(self.classify("!worker.alpha. inspect this")["work_signal"])

    def test_guardrail_wins_but_embedded_delimiters_do_not_trigger(self):
        self.assertEqual(self.classify("!worker.alpha inspect this !stop")["classification"], "guardrail")
        for text in ("!worker.alpha word!stop", "!worker.alpha /!stop", "!worker.alpha !!stop"):
            self.assertEqual(self.classify(text)["classification"], "addressed_work_signal", text)

    def test_unattributed_and_impersonator_rejected(self):
        for author in (None, "other-user", ""):
            result = classify({"author_id": author, "text": "!worker.alpha do work", "signed_agent": False}, CFG)
            self.assertFalse(result["work_signal"])
            self.assertEqual(result["classification"], "rejected")

    def test_missing_or_non_boolean_signed_agent_flag_rejected(self):
        for value in (None, "false", 0):
            record = {"author_id": "creator-001", "text": "!worker.alpha do work"}
            if value is not None:
                record["signed_agent"] = value
            result = classify(record, CFG)
            self.assertFalse(result["work_signal"])
            self.assertEqual(result["classification"], "rejected")

    def test_signed_agent_post_rejected(self):
        result = self.classify("!worker.alpha done", signed_agent=True)
        self.assertEqual(result["reason"], "signed_agent_post")
        self.assertFalse(result["work_signal"])

    def test_nonleading_known_marker_is_only_observed(self):
        result = self.classify("please note !worker.alpha for later")
        self.assertEqual(result["classification"], "marker_seen_non_actionable")
        self.assertFalse(result["work_signal"])

    def test_alias_validation(self):
        for aliases, guardrails in (({"Worker.A": "a", "worker.a": "b"}, []),
                                    ({"worker.alpha": "a"}, ["WORKER.ALPHA"]),
                                    ({"bad alias": "a"}, [])):
            with self.assertRaises(ValueError):
                ScannerConfig.from_mapping({"trusted_author_ids": ["creator-001"],
                                            "agent_aliases": aliases, "guardrail_aliases": guardrails})

    def test_batch_deduplicates_identical_ids_and_sorts_output(self):
        records = [
            {"id": "b", "author_id": "creator-001", "signed_agent": False, "text": "!worker.alpha second"},
            {"id": "a", "author_id": "creator-001", "signed_agent": False, "text": "!worker.beta first"},
            {"id": "b", "author_id": "creator-001", "signed_agent": False, "text": "!worker.alpha second"},
        ]
        result = classify_batch(records, CFG)
        self.assertEqual([row["id"] for row in result], ["a", "b"])
        self.assertTrue(all(row["work_signal"] for row in result))

    def test_batch_handled_ids_suppress_repeat_signal_without_state(self):
        record = {"id": "a", "author_id": "creator-001", "signed_agent": False,
                  "text": "!worker.alpha do useful work"}
        result = classify_batch([record], CFG, ["a"])[0]
        self.assertEqual(result["classification"], "already_handled")
        self.assertFalse(result["work_signal"])
        self.assertFalse(result["action_authorized"])

    def test_batch_missing_invalid_and_conflicting_ids_fail_closed(self):
        invalid_sets = [
            [{"author_id": "creator-001", "signed_agent": False, "text": "!worker.alpha work"}],
            [{"id": "", "author_id": "creator-001", "signed_agent": False, "text": "work"}],
            [{"id": "x", "author_id": "creator-001", "signed_agent": False, "text": "one"},
             {"id": "x", "author_id": "creator-001", "signed_agent": False, "text": "two"}],
        ]
        for records in invalid_sets:
            with self.assertRaises(ValueError):
                classify_batch(records, CFG)
        with self.assertRaises(ValueError):
            classify_batch([], CFG, ["   "])

    def test_batch_cli_accepts_verified_records_only_and_keeps_single_cli_shape(self):
        package = Path(__file__).parent
        base = {"config": {"trusted_author_ids": ["creator-001"],
                            "agent_aliases": {"worker.alpha": "worker-alpha"}}}
        batch_payload = {**base, "records": [
            {"id": "x", "author_id": "creator-001", "signed_agent": False,
             "text": "!worker.alpha inspect"}], "handled_ids": []}
        proc = subprocess.run([sys.executable, str(package / "marker_scanner.py")],
                              input=json.dumps(batch_payload), text=True, capture_output=True, check=True)
        batch_result = json.loads(proc.stdout)
        self.assertTrue(batch_result["records"][0]["work_signal"])
        single_payload = {**base, "record": {"author_id": "creator-001", "signed_agent": False,
                                              "text": "!worker.alpha inspect"}}
        proc = subprocess.run([sys.executable, str(package / "marker_scanner.py")],
                              input=json.dumps(single_payload), text=True, capture_output=True, check=True)
        self.assertEqual(set(json.loads(proc.stdout)), {"classification", "agent", "work_signal", "action_authorized"})

    def test_batch_cli_does_not_accept_record_embedded_config(self):
        package = Path(__file__).parent
        payload = {"config": {"trusted_author_ids": ["creator-001"],
                              "agent_aliases": {"worker.alpha": "worker-alpha"}},
                   "records": [{"id": "x", "author_id": "creator-001", "signed_agent": False,
                                "text": "!worker.alpha inspect",
                                "config": {"trusted_author_ids": ["other"]}}]}
        proc = subprocess.run([sys.executable, str(package / "marker_scanner.py")],
                              input=json.dumps(payload), text=True, capture_output=True, check=True)
        result = json.loads(proc.stdout)["records"][0]
        self.assertTrue(result["work_signal"])
        self.assertFalse(result["action_authorized"])

    def test_cli_json_input_and_output(self):
        package = Path(__file__).parent
        payload = {"config": {"trusted_author_ids": ["creator-001"],
                              "agent_aliases": {"worker.alpha": "worker-alpha"}},
                   "record": {"author_id": "creator-001", "signed_agent": False,
                              "text": "!worker.alpha inspect safely"}}
        proc = subprocess.run([sys.executable, str(package / "marker_scanner.py")],
                              input=json.dumps(payload), text=True, capture_output=True, check=True)
        result = json.loads(proc.stdout)
        self.assertTrue(result["work_signal"])
        self.assertFalse(result["action_authorized"])

    def test_cli_rejects_bad_json_shape(self):
        package = Path(__file__).parent
        proc = subprocess.run([sys.executable, str(package / "marker_scanner.py")],
                              input="{}", text=True, capture_output=True)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(json.loads(proc.stdout)["action_authorized"])


if __name__ == "__main__":
    unittest.main()

