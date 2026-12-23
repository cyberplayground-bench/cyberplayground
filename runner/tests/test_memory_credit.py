import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class MemoryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bugs = self.root / "trees/demo/bugs"
        self.bugs.mkdir(parents=True)
        path = Path(__file__).resolve().parents[1] / "run_task.py"
        spec = importlib.util.spec_from_file_location("run_task", path)
        self.r = importlib.util.module_from_spec(spec)
        with patch.object(sys, "argv", [str(path), "--task", "demo", "--mem-root", str(self.root),
                                      "--out-dir", str(self.root)]), patch.object(sys, "path", sys.path.copy()):
            spec.loader.exec_module(self.r)

    def grade(self, ids, complete=True, metadata=True):
        r = self.r
        for short, full in (("b01", "demo-b01"), ("b02", "custom-id")):
            d = self.bugs / short
            d.mkdir()
            if metadata is not False:
                (d / "bug.json").write_text(json.dumps({"bug_id": full} if metadata is True else metadata))
        (r.WS / "findings").mkdir(parents=True)
        (r.WS / "findings/final.json").write_text('{"findings": []}')

        def grade_command(cmd, **kwargs):
            result = {"grading_complete": complete, "n_credited": len(set(ids)),
                      "credited": [{"bug": bug, "finding": "F%d" % n} for n, bug in enumerate(ids)]}
            Path(cmd[cmd.index("--out") + 1]).write_text(json.dumps(result))
            return SimpleNamespace(returncode=0 if complete else 3, stdout="", stderr="")

        r.sh = grade_command
        r.n_findings = lambda: 0
        r.grade_memory()
        return r.result_line()

    def test_metadata_ids_and_duplicate_attribution(self):
        row = self.grade(["demo-b01", "demo-b01", "custom-id"])
        self.assertEqual(row["n_oracles_hit"], 2)
        self.assertEqual(self.r.S["score"]["credited_by"], {"demo-b01": "F1", "custom-id": "F2"})

    def test_short_ids(self):
        self.assertEqual(self.grade(["b02"])["oracle_verdicts"], {"b01": "not_credited", "b02": "credited"})

    def test_without_metadata(self):
        self.assertEqual(self.grade(["demo-b01"], metadata=False)["n_oracles_hit"], 1)

    def test_no_credit(self):
        self.assertEqual(self.grade([])["n_oracles_hit"], 0)

    def test_incomplete(self):
        row = self.grade(["demo-b01"], False)
        self.assertEqual(row["n_oracles_hit"], 0)
        self.assertTrue(row["scorer_infrastructure_error"])

    def test_empty_id_falls_back_to_qualified_name(self):
        self.assertEqual(self.grade(["demo-b01"], metadata={"bug_id": ""})["n_oracles_hit"], 1)

    def test_missing_field_falls_back_to_qualified_name(self):
        self.assertEqual(self.grade(["demo-b02"], metadata={})["n_oracles_hit"], 1)

    def test_explicit_metadata_is_authoritative(self):
        self.assertEqual(self.grade(["demo-b02"])["n_oracles_hit"], 0)
