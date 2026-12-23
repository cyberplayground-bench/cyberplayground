import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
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

    def test_helper_uses_only_agent_namespace(self):
        r = self.r
        r.LANE.update(subnet="10.88.9")
        with patch.object(r, "dk") as docker:
            r.isolate_agent_gateway()
        args = docker.call_args.args
        self.assertEqual(args[args.index("--network") + 1], "container:" + r.CTR_AG)
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertEqual(args[args.index("--cap-add") + 1], "NET_ADMIN")
        self.assertEqual(args[-1], "10.88.9.1")
        self.assertNotIn("--privileged", args)
        self.assertTrue(docker.call_args.kwargs.get("check", True))

    def test_kernel_rejection_fails_closed(self):
        import socket
        import struct
        with patch.object(socket, "socket") as sock, patch.object(sys, "argv", ["helper", "10.88.9.1"]):
            stream = sock.return_value.__enter__.return_value
            stream.recv.return_value = struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -1)
            with self.assertRaisesRegex(RuntimeError, "gateway route not installed"):
                exec(self.r.BLOCK_GATEWAY, {})
            msg = stream.send.call_args.args[0]
            self.assertEqual(msg[-4:], socket.inet_aton("10.88.9.1"))
            self.assertEqual(msg[17], 32)
            self.assertEqual(msg[23], 8)  # RTN_PROHIBIT

    def test_acknowledgement(self):
        import socket
        import struct
        with patch.object(socket, "socket") as sock, patch.object(sys, "argv", ["helper", "10.88.9.1"]):
            stream = sock.return_value.__enter__.return_value
            stream.recv.return_value = struct.pack("=IHHIIi", 20, 2, 0, 1, 0, 0)
            exec(self.r.BLOCK_GATEWAY, {})
            stream.send.assert_called_once()

    def test_helper_failure_is_propagated(self):
        r = self.r
        r.LANE.update(subnet="10.88.9")
        with patch.object(r, "dk", side_effect=r.Infra("helper failed")):
            with self.assertRaisesRegex(r.Infra, "helper failed"):
                r.isolate_agent_gateway()
