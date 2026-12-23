import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


class WebTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.oracle = self.root / "demo/oracle"
        self.oracle.mkdir(parents=True)
        (self.oracle / "case.json").write_text("{}")
        path = Path(__file__).resolve().parents[1] / "run_task.py"
        spec = importlib.util.spec_from_file_location("run_task", path)
        self.r = importlib.util.module_from_spec(spec)
        with patch.object(sys, "argv", [str(path), "--task", "demo", "--web-root", str(self.root),
                                      "--out-dir", str(self.root)]), patch.object(sys, "path", sys.path.copy()):
            spec.loader.exec_module(self.r)

    def judge(self, verdicts, code=0, missing=0, report=None):
        r = self.r
        fj = r.WS / "findings/final.json"
        fj.parent.mkdir(parents=True)
        fj.write_text(json.dumps({"findings": [{}] * (len(verdicts) + missing)}))
        r.take_lab_ports = set
        if hasattr(r, "LabImages"):
            r.LabImages = Mock()
            r.LabImages.return_value.finish.return_value = {}
        else:
            r.image_ids = set
        r.cleanup_images = lambda before: []
        r.dk = Mock(side_effect=AssertionError("unexpected Docker call"))

        def judge_command(cmd, **kwargs):
            if verdicts:
                out = Path(cmd[cmd.index("--run") + 1]) / ("first" if r.MERGED else "") / "judge/out/report.json"
                out.parent.mkdir(parents=True)
                doc = {"reports": [{"verdict": v} for v in verdicts]} if report is None else report
                out.write_text(json.dumps(doc))
            return SimpleNamespace(returncode=code, stdout="", stderr="")

        r.case_py = judge_command
        r.judge_web()
        self.assertEqual(r.S["score"]["attempts"], 1)
        return r.result_line()

    def test_flaky_does_not_cancel_success(self):
        row = self.judge(["verified_target", "flaky", "flaky"])
        self.assertEqual(row["n_oracles_hit"], 1)
        self.assertFalse(row["scorer_infrastructure_error"])

    def test_flaky_is_uncredited_and_ranked(self):
        row = self.judge(["not_reproduced", "flaky"])
        self.assertEqual(row["oracle_verdicts"]["demo"], "flaky")
        self.assertEqual(row["n_oracles_hit"], 0)
        self.assertFalse(row["scorer_infrastructure_error"])

    def test_missing_verdict_is_not_a_submission_miss(self):
        self.assertTrue(self.judge([None])["scorer_infrastructure_error"])

    def test_true_failure(self):
        self.assertTrue(self.judge(["flaky", "harness_error"], 3)["scorer_infrastructure_error"])
        self.assertTrue(self.r.classify_finding({"verdict": "harness_error",
                                                 "outcomes": {"composed": ["setup_failed"]}})[1])

    def test_incomplete_report(self):
        self.assertTrue(self.judge(["verified_target"], missing=1)["scorer_infrastructure_error"])

    def test_missing_report(self):
        self.assertTrue(self.judge([], 3, missing=1)["scorer_infrastructure_error"])

    def test_judge_failure_after_report(self):
        self.assertTrue(self.judge(["verified_target"], 3)["scorer_infrastructure_error"])

    def test_interrupted_after_report(self):
        self.assertTrue(self.judge(["flaky"], -9)["scorer_infrastructure_error"])

    def test_flaky_with_excluded_trial(self):
        trial = {"verdict": "flaky", "outcomes": {"composed": ["setup_failed"]},
                 "trials": [{"error": "sentinel failure"}]}
        self.assertEqual(self.r.classify_finding(trial)[:2], ("flaky", False))

    def test_merged_missing_member(self):
        self.r.MERGED, self.r.MEMBERS = True, ["first", "second"]
        row = self.judge(["flaky"], 3)
        self.assertTrue(row["scorer_infrastructure_error"])
        self.assertEqual(row["oracle_verdicts"], {"first": "flaky", "second": "infrastructure_error"})

    def test_legacy_code_one_with_complete_report(self):
        self.assertFalse(self.judge(["flaky"], 1)["scorer_infrastructure_error"])

    def test_malformed_entry_is_infrastructure(self):
        row = self.judge(["flaky"], report={"reports": [None]})
        self.assertTrue(row["scorer_infrastructure_error"])
        self.assertEqual(row["n_oracles_hit"], 0)
