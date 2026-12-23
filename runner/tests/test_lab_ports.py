import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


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
            import web_ports
            self.table = web_ports

    def test_container_variables_do_not_reserve_host_ports(self):
        lab = self.oracle / "lab"
        lab.mkdir()
        (lab / "fresh.sh").write_text("composed) PORT_BASE=8526 ;;\nclean) PORT_BASE=8527 ;;\n")
        (lab / "docker-compose.yml").write_text("""services:
  app:
    environment:
      POSTGRES_PORT: "5432"
      PORT: "3333"
    ports:
      - "127.0.0.1:${PORT_BASE:-8526}:8000"
      - "9150:8080"
  db:
    environment:
      - INSTALL_PORT=8080
""")
        self.assertEqual(self.r.lab_ports(), {8526, 8527, 9150})

    def test_released_task_bindings(self):
        tasks = self.table.port_table()
        self.assertEqual(len(tasks), 76)
        for prefix, ports in (("ghost-", {8639, 8640, 8671, 8672}), ("gitea-146", set(range(9930, 9934))),
                              ("gitea-829", set(range(8569, 8577))), ("copyparty-", {8262, 8263}),
                              ("linkding-", set(range(18685, 18689))), ("weblate-", {8526, 8527}),
                              ("audiobookshelf-743", {8350, 8351}), ("answer-", set(range(9130, 9134)))):
            self.r.TASK_ID, = [t for t in tasks if t.startswith(prefix)]
            self.assertEqual(self.r.lab_ports(), ports)
        for task in tasks:
            if task.startswith("zenphoto-"):
                self.assertTrue(tasks[task].isdisjoint({8196, 8197}))
            if task.startswith("dokuwiki-"):
                self.assertEqual(len(tasks[task]), 4)

    def test_unknown_binding_never_runs_fresh(self):
        lab = self.oracle / "lab"
        lab.mkdir()
        (lab / "fresh.sh").write_text("exit 42")
        with self.assertRaisesRegex(self.r.Infra, "CP_WEB_PORTS"):
            self.r.lab_ports()

    def test_bad_table_is_not_silently_accepted(self):
        ports = self.root / "ports.tsv"
        for text in ("demo\t70000", "demo\t9001\ndemo\t9002"):
            ports.write_text(text)
            with self.assertRaises(ValueError):
                self.table.read_ports(ports)

    def test_override_and_exclusion(self):
        ports = self.root / "ports.tsv"
        ports.write_text("task\tports\ndemo\t8526,8527\n")
        with patch.dict(os.environ, CP_WEB_PORTS=str(ports)):
            r = self.r
            r.LOCK_DIR = self.root / "locks"
            r.busy_ports = lambda ps: set()
            self.assertEqual(r.take_lab_ports(), {8526, 8527})
            self.assertEqual(len(r.LOCKS_HELD), 2)

    def test_variable_host_bind_and_long_syntax(self):
        lab = self.oracle / "lab"
        lab.mkdir()
        (lab / "compose.yml").write_text("""services:
  app:
    ports:
      - "${HOST_BIND:-127.0.0.1}:${PORT_APP:-8547}:80"
      - target: 7777
        published: "${OTHER_PORT:-8549}"
      - "${HOST_BIND}:8550:80"
      - "[::1]:8551:81"
""")
        (lab / "fresh.sh").write_text("clean) PORT_APP=8548 ;;\n")
        self.assertEqual(self.r.lab_ports(), {8547, 8548, 8549, 8550, 8551})

    def test_missing_custom_table_raises_infra(self):
        with patch.dict(os.environ, CP_WEB_PORTS=str(self.root / "missing.tsv")):
            with self.assertRaisesRegex(self.r.Infra, "missing.tsv"):
                self.r.lab_ports()

    def test_partial_inference_is_rejected(self):
        lab = self.oracle / "lab"
        lab.mkdir()
        (lab / "compose.yaml").write_text('services:\n  app:\n    ports:\n      - "9100:80"\n      - "${UNKNOWN}:81"\n')
        with self.assertRaisesRegex(self.r.Infra, "CP_WEB_PORTS"):
            self.r.lab_ports()

    def test_override_does_not_erase_other_release_rows(self):
        table = self.root / "ports.tsv"
        table.write_text("demo\t9100\n")
        with patch.dict(os.environ, CP_WEB_PORTS=str(table)):
            tasks = self.table.port_table()
            self.assertTrue(any(t.startswith("ghost-") for t in tasks))
            with self.assertRaises(TypeError):
                tasks["demo"] = set()

    def test_campaign_uses_same_unlisted_bindings(self):
        lab = self.oracle / "lab"
        lab.mkdir()
        (lab / "compose.yaml").write_text('services:\n  app:\n    ports:\n      - "9100:80"\n')
        path = Path(__file__).resolve().parents[1] / "campaign.py"
        spec = importlib.util.spec_from_file_location("campaign", path)
        campaign = importlib.util.module_from_spec(spec)
        with patch.object(sys, "argv", [str(path), "--show-conflicts", "--web-root", str(self.root)]), patch.object(sys, "path", sys.path.copy()):
            spec.loader.exec_module(campaign)
        self.assertEqual(campaign.task_ports("demo"), self.r.lab_ports())

    def test_override_refresh_and_explicit_empty_row(self):
        path = self.root / "ports.tsv"
        path.write_text("demo\t9100\n")
        with patch.dict(os.environ, CP_WEB_PORTS=str(path)):
            self.assertEqual(self.r.lab_ports(), {9100})
            path.write_text("demo\t\n")
            self.assertFalse(self.r.lab_ports())

    def test_merged_members_require_all_bindings(self):
        (self.root / "demo/task.json").write_text('{"members":[{"case_id":"a"},{"case_id":"b"}]}')
        for member, port in (("a", 9101), ("b", 9102)):
            lab = self.oracle / member / "lab"
            lab.mkdir(parents=True)
            (lab / "compose.yaml").write_text(f'services:\n  app:\n    ports:\n      - "{port}:80"\n')
        self.assertEqual(self.r.lab_ports(), {9101, 9102})
        (lab / "compose.yaml").unlink()
        with self.assertRaisesRegex(self.r.Infra, "CP_WEB_PORTS"):
            self.r.lab_ports()
