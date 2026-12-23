import importlib.util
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

        self.inspected = []
        self.removed = []
        self.in_use = set()
        self.tags = {"kept:latest": "old"}
        self.r.dk = self.docker

    def docker(self, *args, **kwargs):
        if args[:2] == ("image", "inspect"):
            output = self.tags[args[-1]]
        elif args[0] == "image":
            output = "".join(f"{iid} {name}\n" for name, iid in self.tags.items())
        elif args[0] == "ps":
            output = "a-container" if args[-1].removeprefix("ancestor=") in self.in_use else ""
        elif args[0] == "container":
            self.inspected.append(args[-1])
            output = f"{self.tags[args[-1]]} {args[-1]}"
        else:
            self.assertEqual(args[0], "rmi")
            self.assertEqual(len(args), 2)
            self.removed.append(args[1])
            output = ""
        return SimpleNamespace(returncode=0, stdout=output)

    def watcher(self):
        with patch("subprocess.Popen") as process:
            process.return_value.stdout = open("/dev/null")
            process.return_value.poll.return_value = None
            return self.r.LabImages(self.r.RUN, self.docker, self.fail)

    def test_exact_tags_for_single_merged_and_retry(self):
        watcher = self.watcher()
        self.tags.update({"wcmmw-ab-clean-app:latest": "one", "wcmssbe-observer:20261103": "two",
                          "another-demo-project:latest": "three"})
        watcher.observe("wcmmw-ab-clean-app:latest", self.r.RUN / "judge/lab")
        watcher.observe("wcmssbe-observer:20261103", self.r.RUN / "judge-retry1/member/lab")
        watcher.observe("another-demo-project:latest", self.r.RUN.parent / "another/judge/lab")
        self.r.cleanup_images(watcher.finish())
        self.assertEqual(self.removed, ["wcmmw-ab-clean-app:latest", "wcmssbe-observer:20261103"])
        self.assertEqual(self.inspected, self.removed)

    def test_preserve_existing_pinned_retagged_and_unrelated(self):
        watcher = self.watcher()
        self.tags.update({"new:latest": "a", "alias:latest": "old", "base@sha256:abc": "b",
                          "registry/app:latest": "c", "other-demo:latest": "d"})
        for tag in self.tags:
            if tag != "other-demo:latest":
                watcher.observe(tag, self.r.RUN / "judge/lab")
        self.tags["new:latest"] = "replacement"
        self.assertEqual(self.r.cleanup_images(watcher.finish()), [])
        self.assertEqual(self.removed, [])

    def test_retains_image_in_use(self):
        self.tags["wcmmw-ab-clean-app:latest"] = "shared"
        self.in_use.add("shared")
        self.assertEqual(self.r.cleanup_images({"wcmmw-ab-clean-app:latest": "shared"}), [])
        self.assertEqual(self.removed, [])

    def test_app_teardown_never_uses_lab_names(self):
        name = self.r.RID + "-app:latest"
        self.tags.update({name: "a", "demo-demo-foreign:latest": "b"})
        self.assertEqual(self.r.cleanup_images(), [name])

    def test_missing_snapshot_leaves_images_alone(self):
        docker = Mock(return_value=SimpleNamespace(returncode=1))
        watcher = self.r.LabImages(self.r.RUN, docker, Mock())
        self.assertEqual(watcher.finish(), {})

    def test_multiple_untagged_images_are_preserved(self):
        docker = Mock(return_value=SimpleNamespace(returncode=0, stdout=(
            "old1 <none>:<none>\nold2 <none>:<none>\n")))
        self.assertEqual(set(self.r.snapshot(docker).values()), {"old1", "old2"})

    def test_retag_during_usage_check(self):
        self.tags["lab:latest"] = "original"
        def change(*args, **kwargs):
            if args[0] == "ps":
                self.tags["lab:latest"] = "replacement"
            return self.docker(*args, **kwargs)
        self.r.dk = change
        self.assertEqual(self.r.cleanup_images({"lab:latest": "original"}), [])
        self.assertFalse(self.removed)

    def test_snapshot_timeout_keeps_images(self):
        import subprocess
        docker = Mock(side_effect=subprocess.TimeoutExpired("docker", 10))
        self.assertIsNone(self.r.snapshot(docker))

    def test_reject_ambiguous_working_directory(self):
        watcher = self.watcher()
        self.tags["new:latest"] = "new"
        for path in ("judge/../lab", "judge-other/lab", "envrun/lab", "judge/member/other"):
            watcher.observe("new:latest", self.r.RUN / path)
        self.assertEqual(watcher.finish(), {})
        self.assertFalse(self.inspected)

    def test_nested_compose_directory(self):
        watcher = self.watcher()
        self.tags["nested:latest"] = "nested"
        watcher.observe("nested:latest", self.r.RUN / "judge/member/lab/services/db")
        self.assertEqual(watcher.finish(), {"nested:latest": "nested"})
