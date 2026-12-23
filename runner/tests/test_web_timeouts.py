import importlib.util
import os
import subprocess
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

        r = self.r
        r.WS.joinpath("findings").mkdir(parents=True)
        r.WS.joinpath("findings/final.json").write_text('{"findings":[{}]}')
        r.LOCK_DIR = self.root / "locks"
        r.lab_ports = lambda: {9150}
        self.probe = r.busy_ports
        r.busy_ports = lambda ports: set()
        if hasattr(r, "LabImages"):
            r.LabImages = Mock()
            r.LabImages.return_value.finish.return_value = {}
        else:
            r.image_ids = set
        r.cleanup_images = lambda before: []
        r.dk = Mock(side_effect=AssertionError("unexpected Docker call"))

    def test_defaults_and_bad_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(self.r.scoring_timeout("CP_JUDGE_WEB_TIMEOUT_S"), 10800)
            for value in ("0", "-1", "nan", "", "9" * 5000):
                os.environ["CP_JUDGE_WEB_TIMEOUT_S"] = value
                with self.assertRaisesRegex(self.r.Infra, "CP_JUDGE_WEB_TIMEOUT_S"):
                    self.r.judge_web()
                self.assertFalse(self.r.LOCKS_HELD)

    @patch.dict(os.environ, CP_JUDGE_WEB_TIMEOUT_S="43200", CP_LAB_PORT_WAIT_S="5")
    def test_judge_timeout_releases_ports(self):
        r = self.r

        def timeout(cmd, **kwargs):
            self.assertEqual(kwargs["timeout"], 43200)
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        r.case_py = timeout
        with self.assertRaisesRegex(r.Infra, "attempt 1 timed out after 43200"):
            r.judge_web()
        self.assertFalse(r.LOCKS_HELD)

    @patch.dict(os.environ, CP_LAB_PORT_WAIT_S="5")
    def test_short_port_wait(self):
        r = self.r
        r.busy_ports = lambda ports: ports
        r.log = lambda msg: None
        with patch.object(r, "time") as clock:
            clock.monotonic.side_effect = [0, 0, 1, 5]
            with self.assertRaisesRegex(r.Infra, "stayed busy for 5 s"):
                r.take_lab_ports()
            clock.sleep.assert_called_once_with(4)
        self.assertFalse(r.LOCKS_HELD)

    def test_stop_materialized_members_before_unlock_on_timeout(self):
        r = self.r
        r.MERGED, r.MEMBERS = True, ["one", "two", "not-started"]
        stops = []

        def call(cmd, **kwargs):
            run = self.root / cmd[cmd.index("--run") + 1]
            if cmd[0] == "judge-task":
                for name in ("one", "two"):
                    (run / name / "lab").mkdir(parents=True)
                raise subprocess.TimeoutExpired(cmd, 2)
            self.assertTrue(r.LOCKS_HELD)
            self.assertEqual(cmd[:4], ["lab", "demo", run.name, "stop"])
            stops.append(run.name)
            if run.name == "one":
                raise subprocess.TimeoutExpired(cmd, 60)
            return SimpleNamespace(returncode=0)
        r.log = lambda msg: None
        r.case_py = call
        with self.assertRaisesRegex(r.Infra, "judge attempt"):
            r.judge_web()
        self.assertEqual(stops, ["one", "two"])
        if hasattr(r, "LabImages"):
            r.LabImages.return_value.finish.assert_called_once_with()
        self.assertFalse(r.LOCKS_HELD)

    def test_busy_probe_failure_releases_partial_locks(self):
        def failed(ports):
            raise OSError("probe failed")
        self.r.busy_ports = failed
        with self.assertRaises(OSError):
            self.r.take_lab_ports()
        self.assertFalse(self.r.LOCKS_HELD)

    def test_timeout_terminates_descendants(self):
        r = self.r
        r.DIND = None
        script = self.root / "common/scripts/case.py"
        script.parent.mkdir(parents=True)
        script.write_text("import subprocess, time\n"
                          "subprocess.Popen(['sleep', '6'])\n"
                          "time.sleep(6)\n")
        # A surviving sleep would keep both output pipes open until it exits.
        start = r.time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as exc:
            r.case_py(["judge", "demo"], timeout=1, check=False, quiet=True)
        self.assertEqual(exc.exception.timeout, 1)
        self.assertLess(r.time.monotonic() - start, 5)

    def test_single_stop_skips_symlink(self):
        r = self.r
        r.case_py = Mock(return_value=SimpleNamespace(returncode=0))
        lab = self.root / "judge/lab"
        lab.parent.mkdir()
        lab.symlink_to(self.oracle)
        r.stop_timed_out_labs(lab.parent)
        r.case_py.assert_not_called()
        lab.unlink()
        lab.mkdir()
        r.stop_timed_out_labs(lab.parent)
        self.assertEqual(r.case_py.call_args.args[0], ["lab", "demo", "stop", "--run", str(lab.parent)])

    def test_nonzero_probe_cannot_grant_lock(self):
        r = self.r
        r.busy_ports = self.probe
        with patch.object(r, "DIND", None), patch("subprocess.run", return_value=SimpleNamespace(
                returncode=1, stderr="probe failed", stdout="")):
            with self.assertRaisesRegex(r.Infra, "probe failed"):
                r.take_lab_ports()
        self.assertFalse(r.LOCKS_HELD)

    def test_dind_budget_runs_inside_exec(self):
        r = self.r
        with patch.object(r, "DIND", "fixture"), patch.object(r, "sh") as transport:
            transport.return_value.returncode = 124
            with self.assertRaises(subprocess.TimeoutExpired):
                r.case_py(["judge-task", "demo"], timeout=20, check=False)
            cmd = transport.call_args.args[0]
            self.assertEqual(cmd[:2], ["docker", "exec"])
            self.assertLess(cmd.index("fixture"), cmd.index(r.JUDGE_WATCHDOG))
            self.assertEqual(cmd[cmd.index(r.JUDGE_WATCHDOG) + 1], "20")
            self.assertGreater(transport.call_args.kwargs["timeout"], 20)
