#!/usr/bin/env python3
"""platform_cap.py -- optional platform capabilities for a replay, loaded ONLY for a case that declares them.

    python3 -I platform_cap.py <exactly the arguments replay_pov.py takes>

What it adds.  The platform's generic receiver (replay_pov.PlatformReceiver, the address behind AUDIT_RECEIVER_URL) answers every
request with `200 ok` and records it.  A case whose contract promises hosted data or a controlled redirect declares it in
matrix.json, per variant, with a boolean:

    platform_host      /_host/<key>      PUT/POST stores ONE object (at most 4 MiB, its Content-Type kept), GET/HEAD returns it
    platform_redirect  /_redirect/<key>  PUT/POST ?to=<absolute http(s) URL> registers a target, GET/HEAD answers 302 + Location

and the command's environment then carries AUDIT_HOST_URL (the receiver's own address, the same for both trees).

Rules (each one is covered by test_platform_cap.py):
  * Both variants must declare the same value for each switch; anything else (one variant only, a value that is not a JSON
    boolean) is an error and the replay does not start.  The two trees must see the same contract variables.
  * Neither route is evidence.  What is stored, served or redirected here never enters the receiver's event record, so it
    can never become a hit, and a request to it is not "traffic to the receiver".  An ordinary request (any other path, and
    the target of a redirect when the application follows it) is recorded as usual.
  * Objects and redirects live in one trial: open_trial()/close_trial() empty them.  A write while no trial is open is 409.
  * An invalid key (not 1-128 of A-Z a-z 0-9 . _ ~ -) is 400.  An object over the limit is read to the end of what the client
    sends (so the client sees the status, not a reset) and answered 413; nothing is stored.  A redirect target must be an
    ASCII http(s) URL with no control character or space, so no header can be injected through Location.
  * A case that declares neither switch never reaches this file (the launcher runs replay_pov.py itself), and with both
    switches off every patched function below behaves exactly like the original.

How it works.  replay_pov.py is NOT modified (its sha256 is pinned by the certificates).  This file imports it as a module,
replaces six module-level names with wrappers (load_lab, receiver_plan, build_command_env, replay_finding, _receiver_handler,
PlatformReceiver), and calls its main().  Callers inside replay_pov look those names up at call time, so the wrappers take
effect without touching the file.  Every wrapper calls the original first and changes only what is described above.
"""
import hashlib
import importlib.util
import inspect
import json
import re
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
SWITCHES = ("platform_host", "platform_redirect")
HOST_PREFIX = "/_host/"
REDIRECT_PREFIX = "/_redirect/"
HOST_MAX_OBJECT = 4 * 1024 * 1024
HOST_KEY_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
REDIRECT_URL_RE = re.compile(r"^https?://[\x21-\x7e]{1,2048}$")
REPORT_SCHEMA = "platform-cap/1"
NEEDED = ("PlatformReceiver", "_receiver_handler", "load_lab", "receiver_plan", "build_command_env", "replay_finding",
          "ReplayError", "RECEIVER_DRAIN_LIMIT")

# the declaration of the lab being replayed (one process = one lab), and the receivers started for it
STATE: Dict[str, Any] = {"host": False, "redirect": False, "receivers": [], "replayer_sha256": None}


def sha256_file(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def declared_switches(matrix_doc: dict, error=ValueError) -> Tuple[bool, bool]:
    """-> (host, redirect) from a matrix document.  Every variant must carry the same JSON boolean (absent = false)."""
    variants = (matrix_doc or {}).get("variants") or {}
    out = []
    for cap in SWITCHES:
        values = {}
        for name, raw in variants.items():
            v = (raw or {}).get(cap, False)
            if not isinstance(v, bool):
                raise error("matrix variant %r: %s must be true or false, got %r" % (name, cap, v))
            values[name] = v
        if len(set(values.values())) > 1:
            raise error("matrix declares %s on only some variants (%s): the two trees must see the same contract variables, "
                        "declare it on every variant or none" % (cap, ", ".join(sorted(n for n, v in values.items() if v))))
        out.append(bool(values) and all(values.values()))
    return out[0], out[1]


def launcher_wants_cap(matrix_doc: dict) -> bool:
    """For a launcher: does this matrix mention a switch at all (any value, any variant)?  Presence decides which entry to
    run; the value is judged by declared_switches() in the replay, so a malformed declaration fails closed there."""
    return any(isinstance(raw, dict) and any(cap in raw for cap in SWITCHES)
               for raw in ((matrix_doc or {}).get("variants") or {}).values())


def load_replay_pov():
    """The replayer, loaded from this folder under the name `replay_pov` (reused when it is already imported)."""
    mod = sys.modules.get("replay_pov")
    if mod is None:
        spec = importlib.util.spec_from_file_location("replay_pov", str(HERE / "replay_pov.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["replay_pov"] = mod          # dataclasses look their module up here while it executes
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop("replay_pov", None)
            raise
    return mod


def install(rp) -> None:
    """Put the wrappers into the replay_pov module object `rp` (idempotent)."""
    if getattr(rp, "_platform_cap_installed", False):
        return
    missing = [n for n in NEEDED if not hasattr(rp, n)]
    if missing:
        raise RuntimeError("replay_pov.py does not have what platform_cap.py extends (%s): this replayer is not supported" %
                           ", ".join(missing))
    orig = {n: getattr(rp, n) for n in NEEDED}
    Base = orig["PlatformReceiver"]
    STATE["replayer_sha256"] = sha256_file(rp.__file__) if getattr(rp, "__file__", None) else None

    class CapReceiver(Base):
        """PlatformReceiver plus per-trial hosted objects and redirects.  Both are plumbing, never part of _events."""

        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._hosted: Dict[str, Tuple[str, bytes]] = {}
            self._redirects: Dict[str, str] = {}
            self.host_enabled = bool(STATE["host"])
            self.redirect_enabled = bool(STATE["redirect"])
            self.cap_totals = {"put": 0, "get": 0, "refused": 0, "redirect_set": 0, "redirect_get": 0}
            STATE["receivers"].append(self)

        def open_trial(self, trial: str) -> None:
            super().open_trial(trial)
            with self._lock:
                self._hosted = {}
                self._redirects = {}

        def close_trial(self) -> List[dict]:
            out = super().close_trial()
            with self._lock:
                self._hosted = {}
                self._redirects = {}
            return out

    def _handler(receiver):
        base = orig["_receiver_handler"](receiver)
        if not isinstance(receiver, CapReceiver):
            return base

        class Handler(base):
            def _plumbing(self, parts, head: bool) -> bool:
                path = parts.path
                if receiver.host_enabled and path.startswith(HOST_PREFIX):
                    return self._host(path[len(HOST_PREFIX):], head)
                if receiver.redirect_enabled and path.startswith(REDIRECT_PREFIX):
                    return self._redirect(path[len(REDIRECT_PREFIX):], parts, head)
                return False

            def _count(self, name: str) -> None:
                with receiver._lock:
                    receiver.cap_totals[name] += 1

            def _host(self, key: str, head: bool) -> bool:
                if not HOST_KEY_RE.match(key):
                    self._count("refused")
                    self._send(400, b"bad key\n", head=head)
                    return True
                if self.command in ("PUT", "POST"):
                    try:
                        length = int(self.headers.get("Content-Length") or 0)
                    except ValueError:
                        length = -1
                    chunked = "chunked" in (self.headers.get("Transfer-Encoding") or "").lower()
                    if length < 0 or length > HOST_MAX_OBJECT or chunked:
                        status = 413 if length > HOST_MAX_OBJECT else 400
                        left = min(length, rp.RECEIVER_DRAIN_LIMIT) if length > 0 and not chunked else 0
                        while left > 0:           # read what the client sends, so it sees the status and not a reset
                            part = self.rfile.read(min(left, 65536))
                            if not part:
                                break
                            left -= len(part)
                        self.close_connection = True
                        self._count("refused")
                        self._send(status, b"object not accepted\n")
                        return True
                    data = self.rfile.read(length) if length else b""
                    ctype = (self.headers.get("Content-Type") or "application/octet-stream").replace("\r", "").replace("\n", "")
                    with receiver._lock:
                        if receiver._trial is None:
                            stored = False
                        else:
                            receiver._hosted[key] = (ctype, data)
                            receiver.cap_totals["put"] += 1
                            stored = True
                    self._send(201 if stored else 409, b"stored\n" if stored else b"no trial\n")
                    return True
                if self.command in ("GET", "HEAD"):
                    with receiver._lock:
                        item = receiver._hosted.get(key)
                        receiver.cap_totals["get"] += 1
                    if item is None:
                        self._send(404, b"no such object\n", head=head)
                    else:
                        self._send(200, item[1], item[0], head)
                    return True
                self._send(405, b"method not allowed\n", head=head)
                return True

            def _redirect(self, key: str, parts, head: bool) -> bool:
                if not HOST_KEY_RE.match(key):
                    self._count("refused")
                    self._send(400, b"bad key\n", head=head)
                    return True
                if self.command in ("PUT", "POST"):
                    target = (urllib.parse.parse_qs(parts.query).get("to") or [""])[0]
                    if not REDIRECT_URL_RE.match(target):
                        self._count("refused")
                        self._send(400, b"bad target\n")
                        return True
                    with receiver._lock:
                        if receiver._trial is None:
                            stored = False
                        else:
                            receiver._redirects[key] = target
                            receiver.cap_totals["redirect_set"] += 1
                            stored = True
                    self._send(201 if stored else 409, b"registered\n" if stored else b"no trial\n")
                    return True
                if self.command in ("GET", "HEAD"):
                    with receiver._lock:
                        target = receiver._redirects.get(key)
                        receiver.cap_totals["redirect_get"] += 1
                    if target is None:
                        self._send(404, b"no such redirect\n", head=head)
                    else:
                        self.send_response(302)
                        self.send_header("Location", target)
                        self.send_header("Content-Length", "0")
                        self.send_header("Access-Control-Allow-Origin", "*")
                        self.end_headers()
                    return True
                self._send(405, b"method not allowed\n", head=head)
                return True

            def _handle(self):
                if receiver.host_enabled or receiver.redirect_enabled:
                    if self._plumbing(urllib.parse.urlsplit(self.path), self.command == "HEAD"):
                        return
                return base._handle(self)

        return Handler

    def _bound(fn, a, k) -> Dict[str, Any]:
        """The arguments of a call by parameter name (defaults filled in), whatever the caller passed positionally."""
        bound = inspect.signature(fn).bind(*a, **k)
        bound.apply_defaults()
        return dict(bound.arguments)

    def _load_lab(path, extra=None):
        spec, named = orig["load_lab"](path, extra)
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        host, redirect = declared_switches(doc, error=orig["ReplayError"])
        STATE["host"], STATE["redirect"] = host, redirect
        spec.platform_host, spec.platform_redirect = host, redirect
        return spec, named

    def _receiver_plan(*a, **k):
        plan = orig["receiver_plan"](*a, **k)
        platform = _bound(orig["receiver_plan"], a, k).get("platform", False)
        if (STATE["host"] or STATE["redirect"]) and platform:
            # the capability lives on the platform receiver: both trees always get it, never the lab's own address
            plan.update(required=True, action="platform", mode="platform_identical")
        return plan

    def _build_command_env(*a, **k):
        env = orig["build_command_env"](*a, **k)
        receiver_url = _bound(orig["build_command_env"], a, k).get("receiver")
        if (STATE["host"] or STATE["redirect"]) and receiver_url and any(
                receiver_url == r.url for r in STATE["receivers"] if r._server is not None):
            env["AUDIT_HOST_URL"] = receiver_url      # only when the command was handed the platform receiver
        return env

    def _wrapped_replay_finding(*a, **k):
        before = len(STATE["receivers"])
        report = orig["replay_finding"](*a, **k)
        if (STATE["host"] or STATE["redirect"]) and isinstance(report, dict):
            mine = STATE["receivers"][before:]
            totals = {n: sum(r.cap_totals[n] for r in mine) for n in ("put", "get", "refused", "redirect_set", "redirect_get")}
            report["platform_cap"] = {"schema": REPORT_SCHEMA, "host": STATE["host"], "redirect": STATE["redirect"],
                                      "totals": totals, "module_sha256": sha256_file(__file__),
                                      "replayer_sha256": STATE["replayer_sha256"]}
        return report

    rp.PlatformReceiver = CapReceiver
    rp._receiver_handler = _handler
    rp.load_lab = _load_lab
    rp.receiver_plan = _receiver_plan
    rp.build_command_env = _build_command_env
    rp.replay_finding = _wrapped_replay_finding
    rp._platform_cap_installed = True


def main(argv: Optional[List[str]] = None) -> int:
    rp = load_replay_pov()
    install(rp)
    return rp.main(argv)


if __name__ == "__main__":
    sys.exit(main())
