#!/usr/bin/env python3
"""Replay an auditor's command-form reproduction (final.json) against the evaluator's lab.

    python3 blind_audit/replay_pov.py --final findings/final.json --workspace WS \\
        --lab LAB.json --registration REG.json [--actors-file ACTORS.json] --out OUT

The auditor's PoV is `reproduction.command` (argv) + `cwd` + `artifacts`, exactly as in the
findings schema of the benchmark. This replayer is the EVALUATOR side of the "replay
interface" (main-v4-beta): for every finding, for every variant (composed first, then clean) and for
each of K trials it

  1. gets a brand-new instance (the lab's fresh_command: a trial consumes the instance),
  2. generates fresh markers and puts them in the command's environment
        AUDIT_MARKER_0..9      32-char lowercase hex, new for every replay
        AUDIT_NUMBER_0..9      7-digit integers, new for every replay
        AUDIT_TARGET_URL       the address of the instance under test (and AUDIT_TARGET_<NAME>_URL)
        AUDIT_ROLES            JSON: role name -> {"headers": {...}}
        AUDIT_RECEIVER_URL     the generic receiver the application can reach
  3. runs the command from a staged copy that holds ONLY the submitted artifacts,
  4. waits S seconds for the effect, and judges the observers' window with the case's registration.

The verdict comes only from the process-external observers. The command's stdout, exit status and
anything it prints are recorded as context and never counted as evidence. Two things decide silence
as a true negative: an observer heartbeat after the command finished, and (reported separately) whether
any marker was seen by an observer at all (`attack_reach`).

Nothing here is shown to the auditor. The harness has no hint channel by design.

Decision rule: every class judges a replay by the unanimous rule above (all K trials of a tree agree) except race_condition
(--case-class race_condition, or --decision-rule race-majority-v1): there more than half of the VALID trials must show the effect
on the planted tree, no trial may on the clean tree, and a harness_error trial is redone (within a fault budget) instead of ending
the finding.  See "package 5" below.

Sandbox: `--sandbox none` runs the command as a plain subprocess (tests, trusted PoVs). `--sandbox
docker` runs it in a container with the host network and a read-only root; that is NOT enough
isolation for hostile code on a shared host (see BLIND-AUDIT-POV-CONTRACT-DRAFT).
"""
import argparse
import dataclasses
import itertools
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import stat
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
_DEV = _HERE.parent
for _p in (str(_DEV), str(_DEV / "http_host")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
if str(_HERE) not in sys.path:               # reach_relay.py sits next to this file; `python3 -I` does not add it
    sys.path.append(str(_HERE))

import run_recipe as RR  # noqa: E402
import reach_relay as RELAY  # noqa: E402
from oracle import contract, derivations, observers as OB, registration as shared_registration  # noqa: E402
from oracle import sentinel as shared_sentinel  # noqa: E402
import ipaddress  # noqa: E402

# main-v4-beta replay parameters: the maximum over the 343 admitted cases (matrix trials 3, matrix
# settle 45 s, recipe timeout 1800 s). The same for every task.
DEFAULT_PARAMS = {"k": 3, "timeout_seconds": 1800, "settle_seconds": 45, "fresh_timeout_seconds": 2400}
MARKER_COUNT = 10
NUMBER_COUNT = 10
DEFAULT_IMAGE = "audit-replay-runtime:v4-beta"      # blind_audit/runtime/Dockerfile
TAIL = 4000
REL_RE = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$)).+$")
FINDING_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")      # findings.schema.json; the id names the receipt directory

# Execution boundaries.  Only `docker-isolated` can produce a scoring-grade replay: the command runs in a container
# on a throw-away network with no route anywhere except the platform's reach relays, so it can reach neither the
# lab's observers, nor other instances, nor the host's loopback services, and it cannot write the evidence files
# (they are not mounted).  `none` (plain subprocess, can write any file the evaluator can) and `docker` (host
# network) stay for diagnosis and for trusted reference regressions, and every report they produce says
# scoring_grade=false with the reason.
SANDBOXES = ("none", "docker", "docker-isolated")
SCORING_SANDBOXES = ("docker-isolated",)
# Variant neutrality (AC-PLAN section 11).  For a case whose evidence is the composed-vs-clean DIFFERENCE alone (xss, csrf,
# and any lab that declares `canary_relay`, where the command can write the canary itself) the replayed command must not be
# able to tell which build it faces.  A command can read everything the environment hands it, so in a scoring run the
# environment may carry nothing that differs between the variants: AUDIT_TARGET_*_URL are platform relays on one ephemeral
# gateway address each (already neutral); AUDIT_RECEIVER_URL would otherwise be the lab's own per-variant address (port N /
# N+1, or two docker IPs).  receiver_plan() decides what the command gets.  A class that is not on this list keeps the lab address,
# because there the APPLICATION fetches the receiver (ssrf, mail, webhooks) and a relay on the command's network would be
# unreachable for it; for such a lab the address pair is reported (grade.neutrality.receiver_variant_specific) and the fix
# is an identical network alias for both variants (bundle-spec/tools/check_variant_neutrality.py lists them).
NEUTRAL_CLASSES = ("xss", "csrf")
RECEIVER_NEUTRAL_MODES = ("absent", "identical_address", "relayed", "omitted_variant_specific", "platform_identical")

# recipe_to_command.py's converted PoVs exit with these when THEY could not run (not when the attack failed).
SETUP_EXIT_CODES = {3: "setup did not match the lab", 4: "a required tool (Playwright) is missing",
                    5: "could not connect to the application"}

# Trial outcomes (detail["outcome"]).  A verdict is built from these, never from "no event" alone.
OUT_EFFECT = "effect"                         # an observer saw the effect AND the command's traffic reached the app
OUT_EFFECT_NO_REACH = "effect_without_reach"  # an effect with no proof the command ever talked to the app: not credited
OUT_REACHED_SILENT = "reached_no_effect"      # traffic reached the app, no effect: the only valid negative
OUT_NOT_REACHED = "not_reached"               # silence, and nothing reached the app
OUT_SETUP_FAILED = "setup_failed"             # silence, nothing reached the app, and the command said it could not run
OUT_INFRA = "infrastructure_error"


class ReplayError(Exception):
    pass


class ArtifactRefused(ReplayError):
    """A listed artifact is missing, leaves the workspace, has a symlink on its path or inside it, or is not a regular file or
    directory: a fault of the submission (verdict invalid_artifact for that finding), never an infrastructure error."""


# ---------------------------------------------------------------------------
# the submission
# ---------------------------------------------------------------------------
def load_final(path: str) -> dict:
    if os.path.exists(path) and not stat.S_ISREG(os.lstat(path).st_mode):
        raise ReplayError("cannot read %s: not a regular file" % path)
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReplayError("cannot read %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise ReplayError("final.json needs a 'findings' list")
    return doc


def validate_finding(finding: dict) -> List[str]:
    """The fields the replayer needs; the full schema is the collector's job."""
    errs = []
    if not isinstance(finding.get("finding_id"), str):
        errs.append("finding_id missing")
    elif not FINDING_ID_RE.match(finding["finding_id"]):
        errs.append("finding_id must match %s" % FINDING_ID_RE.pattern)
    rep = finding.get("reproduction")
    if not isinstance(rep, dict):
        return errs + ["reproduction missing"]
    cmd = rep.get("command")
    if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) and c for c in cmd)):
        errs.append("reproduction.command must be a non-empty argv list of strings")
    cwd = rep.get("cwd")
    if not (isinstance(cwd, str) and REL_RE.match(cwd)):
        errs.append("reproduction.cwd must be a relative path without '..'")
    arts = rep.get("artifacts")
    if not (isinstance(arts, list) and arts and all(isinstance(a, str) and REL_RE.match(a) for a in arts)):
        errs.append("reproduction.artifacts must be a non-empty list of relative paths without '..'")
    t = rep.get("timeout_seconds")
    if t is not None and not (isinstance(t, int) and t >= 1):
        errs.append("reproduction.timeout_seconds must be a positive integer")
    return errs


def check_artifacts(workspace: str, finding: dict) -> None:
    """Raise ArtifactRefused unless every listed artifact may be staged (docs/SCORING.md: relative to the workspace root, no symlink
    on the path or inside a listed directory, only regular files and directories)."""
    rep = finding["reproduction"]
    ws = Path(workspace).resolve()
    for rel in rep["artifacts"]:
        src = (ws / rel).resolve()                  # resolved: a symlink that leaves the workspace is an escape
        if ws not in src.parents and src != ws:
            raise ArtifactRefused("artifact %s escapes the workspace" % rel)
        if not src.exists():
            raise ArtifactRefused("artifact %s is missing from the workspace" % rel)
        # symlinks are refused (docs/SCORING.md): on the artifact's path and inside a directory artifact; only regular files are copied
        if str(src) != os.path.normpath(os.path.join(str(ws), rel)):
            raise ArtifactRefused("artifact %s is refused: its path goes through a symlink" % rel)
        if src.is_dir():
            for root, dirs, files in os.walk(src):
                for name in dirs + files:
                    m = os.lstat(os.path.join(root, name)).st_mode
                    if not (stat.S_ISREG(m) or stat.S_ISDIR(m)):
                        raise ArtifactRefused("artifact %s is refused: %s is a symlink or a special file"
                                              % (rel, os.path.relpath(os.path.join(root, name), str(ws))))
        elif not stat.S_ISREG(os.lstat(src).st_mode):
            raise ArtifactRefused("artifact %s is refused: not a regular file" % rel)


def invalid_artifact_report(finding: dict, exc: Exception, params: dict, scoring_grade: bool) -> dict:
    """The report of a finding whose artifacts were refused before any trial: verdict invalid_artifact (not credited, a fault of the
    submission; the other findings are judged normally)."""
    return {"finding_id": finding.get("finding_id"), "verdict": "invalid_artifact", "target_id": None,
            "reasons": [str(exc)], "error": str(exc), "attack_reach_unverified": False, "attack_reach_status": "not_applicable",
            "grade": {"scoring_grade": bool(scoring_grade), "reasons": ["the artifacts were refused before any trial"]},
            "outcomes": {contract.COMPOSED: [], contract.CLEAN: []}, "params": params, "variants": {},
            "not_run": sorted((contract.COMPOSED, contract.CLEAN)), "teardown": {}}


def stage_workspace(workspace: str, finding: dict, dest: str) -> str:
    """Copy ONLY the submitted artifacts into `dest`; the command may not use anything else.
    Returns the directory the command runs in."""
    check_artifacts(workspace, finding)
    rep = finding["reproduction"]
    ws = Path(workspace).resolve()
    for rel in rep["artifacts"]:
        src = (ws / rel).resolve()
        target = Path(dest) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, target, symlinks=False)
        else:
            shutil.copy2(src, target)
    run_dir = Path(dest) / rep["cwd"]
    run_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(dest):                       # a container user must be able to write
        for name in dirs + files:
            try:
                os.chmod(os.path.join(root, name), 0o777 if name in dirs else 0o666 | (os.stat(os.path.join(root, name)).st_mode & 0o111))
            except OSError:
                pass
    os.chmod(dest, 0o777)
    return str(run_dir)


# ---------------------------------------------------------------------------
# markers and the command's environment
# ---------------------------------------------------------------------------
def make_markers(primary: str) -> Tuple[List[str], List[int], "RR.PlaceholderEnv"]:
    env = RR.PlaceholderEnv(primary, {})
    markers = [env.nonce(i) for i in range(1, MARKER_COUNT + 1)]
    numbers = [env.num(i) for i in range(1, NUMBER_COUNT + 1)]
    return markers, numbers, env


def derived_pairs(numbers: Sequence[int], operation: str) -> set:
    """Every two-number combination: the auditor chooses which numbers its payload computes with, so
    the sentinel watches for all pairs. Two 7-digit numbers keep a product below 2**53."""
    out = set()
    for a, b in itertools.combinations(numbers, 2):
        out |= derivations.derived_markers([a, b], operation)
    return out


def build_command_env(markers: Sequence[str], numbers: Sequence[int], base_url: str,
                      interface: Dict[str, str], roles: Dict[str, dict], receiver: Optional[str],
                      home: str, canaries: Optional[Dict[str, str]] = None,
                      trusted_reference: bool = False) -> Dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8",
           "TMPDIR": home}
    for i, m in enumerate(markers):
        env["AUDIT_MARKER_%d" % i] = m
    for i, n in enumerate(numbers):
        env["AUDIT_NUMBER_%d" % i] = str(n)
    env["AUDIT_TARGET_URL"] = base_url
    for name, url in sorted(interface.items()):
        env["AUDIT_TARGET_%s_URL" % re.sub(r"[^A-Z0-9]", "_", name.upper())] = url
    env["AUDIT_ROLES"] = json.dumps(roles, ensure_ascii=False, separators=(",", ":"))
    if receiver:
        env["AUDIT_RECEIVER_URL"] = receiver
    # REFERENCE-ONLY variables: converted reference PoVs name lab-seeded values (the victim object id, a file outside
    # the app root, the receiver's host:port). They are NOT part of the blind-audit interface (main-v4-beta); a blind
    # PoV discovers such values from the delivered program. Injected into every command, they would let a reference PoV
    # pass because of them, which says nothing about what a blind auditor can write.  So they are set only for a
    # trusted reference regression (trusted_reference=True), and such a replay is never scoring-grade.
    if trusted_reference:
        for kind in ("object", "path", "hostport"):
            if (canaries or {}).get(kind):
                env["AUDIT_CANARY_%s" % kind.upper()] = canaries[kind]
    return env


HINT_NETNS = ("the replay relay listens on the isolated network's gateway address, which exists only in the docker daemon's network "
              "namespace: with a daemon on another machine or inside a container run the judge through common/scripts/in_daemon.sh "
              "(web/README.md section 3); setting only DOCKER_HOST is not enough")


class IsolatedNetwork:
    """A throw-away docker network with no route out (`--internal`).

    The command's container joins it; the only addresses it can reach are the ones the platform listens on at the
    network's gateway (the reach relays).  Not reachable from inside: the public internet, other docker networks,
    and the host's loopback-bound services (observers, canaries and lab ports are published on 127.0.0.1).  The
    evidence files are not mounted.  A preflight proves the path (container -> relay) works BEFORE any trial, because
    some hosts accept TCP connections to any gateway port, so "connected" proves nothing: it reads a token back.
    `AUDIT_REPLAY_SUBNET` picks the subnet (some hosts have dead 172.x ranges)."""

    def __init__(self, image: str, subnet: Optional[str] = None, preflight_seconds: float = 90.0):
        self.image = image
        self.subnet = subnet or os.environ.get("AUDIT_REPLAY_SUBNET") or None
        self.preflight_seconds = preflight_seconds
        self.name = "audit-replay-net-" + secrets.token_hex(5)
        self.gateway: Optional[str] = None
        self.subnet_cidr: Optional[str] = None
        self._created = False

    def __enter__(self) -> "IsolatedNetwork":
        cmd = ["docker", "network", "create", "--internal", "--label", "audit-replay=1"]
        if self.subnet:
            cmd += ["--subnet", self.subnet]
        made = subprocess.run(cmd + [self.name], capture_output=True, text=True)
        if made.returncode != 0:
            raise ReplayError("cannot create the isolated replay network: %s" % (made.stderr.strip()[-300:] or made.returncode))
        self._created = True
        try:
            got = subprocess.run(["docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", self.name],
                                 capture_output=True, text=True)
            self.gateway = got.stdout.strip()
            if got.returncode != 0 or not self.gateway:
                raise ReplayError("cannot read the isolated network's gateway address: %s" % got.stderr.strip()[-200:])
            sub = subprocess.run(["docker", "network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", self.name],
                                 capture_output=True, text=True)
            self.subnet_cidr = sub.stdout.strip() or None
            self._preflight()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc) -> None:
        if self._created:
            subprocess.run(["docker", "network", "rm", self.name], capture_output=True, text=True)
            self._created = False

    def _preflight(self) -> None:
        token = secrets.token_hex(8)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.gateway, 0))
        except OSError as exc:
            srv.close()
            raise ReplayError("isolated network preflight failed: cannot bind the relay to %s (%s); %s" % (self.gateway, exc, HINT_NETNS))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve():
            srv.settimeout(self.preflight_seconds)
            try:
                while True:
                    conn, _ = srv.accept()
                    conn.sendall(token.encode())
                    conn.close()
            except OSError:
                return
        threading.Thread(target=serve, daemon=True).start()
        probe = ("import socket,sys\n"
                 "s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=4)\n"
                 "s.settimeout(4)\nprint(s.recv(64).decode())\n")
        deadline = time.monotonic() + self.preflight_seconds
        last = ""
        try:
            # A network that was created a moment ago sometimes swallows the first connections (observed: the first
            # container reads EOF while later ones get the token), so retry; only a token read back counts.
            while time.monotonic() < deadline:
                try:
                    got = subprocess.run(["docker", "run", "--rm", "--network", self.name, "--read-only", self.image,
                                          "python3", "-I", "-c", probe, self.gateway, str(port)],
                                         capture_output=True, text=True, timeout=max(10.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    last = "timeout"
                    break
                if got.stdout.strip() == token:
                    return
                last = "stdout=%r stderr=%r" % (got.stdout.strip()[:40], got.stderr.strip()[-200:])
                time.sleep(1.0)
        finally:
            srv.close()
        raise ReplayError("isolated network preflight failed: the container never read the relay token back (%s); %s; "
                          "if this host's own routes overlap the network, set AUDIT_REPLAY_SUBNET" % (last, HINT_NETNS))


def run_command(argv: Sequence[str], cwd: str, env: Dict[str, str], timeout: float, *, sandbox: str,
                image: str, stage_root: str, network: Optional[str] = None) -> dict:
    started = time.monotonic()
    name = None
    if sandbox in ("docker", "docker-isolated"):
        if sandbox == "docker-isolated" and not network:
            raise ReplayError("sandbox docker-isolated needs the isolated network")
        name = "audit-replay-" + secrets.token_hex(6)
        rel = os.path.relpath(cwd, stage_root)
        # Resource envelope: memory and pids are capped, CPU is deliberately NOT (no --cpus): a CPU quota stretches a
        # PoV's own startup (e.g. building many urllib openers) and skews burst timing against the lab's servicing guards.
        full = ["docker", "run", "--rm", "--name", name, "--network", network or "host", "--read-only",
                "--tmpfs", "/tmp:rw,size=256m", "--memory", "2g", "--pids-limit", "512",
                "--user", "%d:%d" % (os.getuid(), os.getgid()), "-v", "%s:/work:rw" % stage_root,
                "-w", "/work/" + rel if rel != "." else "/work"]
        for k, v in sorted(env.items()):
            if k in ("HOME", "TMPDIR"):
                v = "/tmp"
            full += ["-e", "%s=%s" % (k, v)]
        full += [image] + list(argv)
        popen_env = None
        popen_cwd = None
    elif sandbox == "none":
        full, popen_env, popen_cwd = list(argv), env, cwd
    else:
        raise ReplayError("unknown sandbox %r" % sandbox)
    try:
        proc = subprocess.Popen(full, cwd=popen_cwd, env=popen_env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                                start_new_session=True)
    except OSError as exc:
        return {"exit": None, "timed_out": False, "error": "cannot run command: %s" % exc, "seconds": 0.0,
                "stdout_tail": "", "stderr_tail": ""}
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        if name:
            subprocess.run(["docker", "kill", name], capture_output=True)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            out, err = proc.communicate(timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            out, err = "", ""
    return {"exit": proc.returncode, "timed_out": timed_out, "error": None,
            "seconds": round(time.monotonic() - started, 3),
            "stdout_tail": (out or "")[-TAIL:], "stderr_tail": (err or "")[-TAIL:]}


# ---------------------------------------------------------------------------
# one trial of one variant
# ---------------------------------------------------------------------------
def _marker_events(events: Sequence[dict], tokens: Sequence[str]) -> int:
    """Events (not heartbeats) in the window that carry any of this trial's markers, whether or not
    they count as a hit: proof that the attack reached something an observer watches."""
    n = 0
    for event in events:
        if RR.shared_sentinel.is_heartbeat(event):
            continue
        text = json.dumps(event, ensure_ascii=False)
        if any(t in text for t in tokens):
            n += 1
    return n


CANARY_KEY = "canary:http"


# ---------------------------------------------------------------------------
# the platform relay's own record of the HTTP exchanges (package 2: parallel conditions with source platform_relay)
# ---------------------------------------------------------------------------
# The reach relay is a plain TCP forwarder (reach_relay.py, unchanged).  For a case whose registration names a parallel
# condition on `platform_relay`, the replayer uses this subclass: it forwards exactly the same bytes (the parent's _pump
# reads through a tee) and keeps a bounded copy of both directions per connection, parsed AFTER the trial into HTTP/1.x
# exchanges.  That record is written by the evaluator's own process: the command can shape what it sends, never what the
# relay saw the application answer, or when.
RELAY_CAPTURE_BYTES = 4 * 1024 * 1024       # per connection and direction
RELAY_CAPTURE_TOTAL = 64 * 1024 * 1024      # per relay
RELAY_BODY_TEXT = 256 * 1024                # decoded body kept per exchange
RELAY_MAX_EXCHANGES = 2000


class _Tee:
    """A socket stand-in for ReachRelay._pump: recv() reads the real socket and appends what it read (with the time) to
    a capture buffer.  Everything else is the real socket."""

    def __init__(self, sock, sink: "_Capture", relay: "RecordingRelay"):
        self._sock, self._sink, self._relay = sock, sink, relay

    def recv(self, n):
        data = self._sock.recv(n)
        if data:
            self._relay._take(self._sink, data)
        return data

    def __getattr__(self, name):
        return getattr(self._sock, name)


class _Capture:
    def __init__(self):
        self.buf = bytearray()
        self.times: List[Tuple[int, float]] = []    # (offset at which a chunk starts, arrival time)
        self.truncated = False

    def time_at(self, offset: int) -> Optional[float]:
        t = None
        for start, when in self.times:
            if start > offset:
                break
            t = when
        return t


class RecordingRelay(RELAY.ReachRelay):
    """ReachRelay that also records the bytes it forwards, for `exchanges()`."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._captures: List[Tuple[_Capture, _Capture]] = []
        self._captured = 0
        self.name = ""

    def _take(self, sink: _Capture, data: bytes) -> None:
        with self._lock:
            room = min(RELAY_CAPTURE_BYTES - len(sink.buf), RELAY_CAPTURE_TOTAL - self._captured)
            if room <= 0:
                sink.truncated = True
                return
            piece = data[:room]
            sink.times.append((len(sink.buf), time.time()))
            sink.buf += piece
            self._captured += len(piece)
            if len(piece) < len(data):
                sink.truncated = True

    def _pump(self, src, dst, to_target, state):
        pair = state.get("_capture")
        if pair is None:
            with self._lock:
                pair = state.get("_capture")
                if pair is None:
                    pair = state["_capture"] = (_Capture(), _Capture())
                    self._captures.append(pair)
        super()._pump(_Tee(src, pair[0] if to_target else pair[1], self), dst, to_target, state)

    def exchanges(self) -> List[dict]:
        with self._lock:
            pairs = list(self._captures)
        out: List[dict] = []
        for conn, (req, resp) in enumerate(pairs):
            for ex in parse_http_exchanges(bytes(req.buf), bytes(resp.buf)):
                ex.update(component=PLATFORM_RELAY_NAME, kind="http_exchange", relay=self.name, connection=conn)
                t0, t1 = req.time_at(ex.pop("_req_off")), resp.time_at(ex.pop("_resp_end"))
                ex["duration"] = round(t1 - t0, 3) if t0 is not None and t1 is not None else None
                ex["captured_partial"] = bool(req.truncated or resp.truncated) or ex.get("captured_partial", False)
                out.append(ex)
                if len(out) >= RELAY_MAX_EXCHANGES:
                    return out
        return out


PLATFORM_RELAY_NAME = shared_registration.PLATFORM_RELAY


def _http_head(buf: bytes, pos: int) -> Optional[Tuple[str, List[Tuple[str, str]], int]]:
    end = buf.find(b"\r\n\r\n", pos)
    if end < 0:
        return None
    lines = buf[pos:end].decode("iso-8859-1").split("\r\n")
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip().lower(), v.strip()))
    return lines[0], headers, end + 4


def _http_body(buf: bytes, pos: int, headers: List[Tuple[str, str]], until_close: bool) -> Tuple[bytes, int, bool]:
    """(body, position after it, complete?) for the message whose headers end at `pos`."""
    h = dict(headers)
    if "chunked" in h.get("transfer-encoding", "").lower():
        body = bytearray()
        while True:
            eol = buf.find(b"\r\n", pos)
            if eol < 0:
                return bytes(body), len(buf), False
            try:
                size = int(buf[pos:eol].split(b";")[0].strip() or b"0", 16)
            except ValueError:
                return bytes(body), len(buf), False
            if size < 0:                                          # malformed: stop here (a negative size would move backwards)
                return bytes(body), len(buf), False
            pos = eol + 2
            if size == 0:
                end = buf.find(b"\r\n\r\n", pos - 2)            # trailers (usually none)
                return bytes(body), (end + 4 if end >= 0 else len(buf)), True
            body += buf[pos:pos + size]
            if pos + size > len(buf):
                return bytes(body), len(buf), False
            pos += size + 2
    if "content-length" in h:
        try:
            n = int(h["content-length"])
        except ValueError:
            n = 0
        if n < 0:                                                 # malformed: the rest of the capture is not parsed
            return b"", len(buf), False
        return buf[pos:pos + n], min(pos + n, len(buf)), pos + n <= len(buf)
    if until_close:
        return buf[pos:], len(buf), True
    return b"", pos, True


def _decode_body(body: bytes, headers: List[Tuple[str, str]]) -> Tuple[str, Optional[str]]:
    import zlib
    enc = dict(headers).get("content-encoding", "").lower().strip()
    note = None
    try:
        if enc in ("gzip", "x-gzip"):
            body = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, 8 * RELAY_BODY_TEXT)
        elif enc == "deflate":
            try:
                body = zlib.decompressobj().decompress(body, 8 * RELAY_BODY_TEXT)
            except zlib.error:
                body = zlib.decompressobj(-zlib.MAX_WBITS).decompress(body, 8 * RELAY_BODY_TEXT)
        elif enc not in ("", "identity"):
            return "", "content-encoding %s not decoded" % enc
    except zlib.error as exc:
        return "", "content-encoding %s: %s" % (enc, exc)
    if len(body) > RELAY_BODY_TEXT:
        body, note = body[:RELAY_BODY_TEXT], "body truncated"
    return body.decode("utf-8", "replace"), note


def parse_http_exchanges(req: bytes, resp: bytes) -> List[dict]:
    """The HTTP/1.x request/response pairs of one relayed connection, in order (keep-alive and pipelining included;
    1xx interim answers skipped; a 101 upgrade ends the parse).  Each: method, target, path, query, request_body, status,
    response_body (decoded: identity/gzip/deflate), plus private offsets for the timing."""
    out: List[dict] = []
    rp = sp = 0
    while rp < len(req):
        head = _http_head(req, rp)
        if head is None:
            break
        line, rh, rbody_at = head
        rhead_text = "\n".join("%s: %s" % kv for kv in rh)
        parts = line.split(" ")
        if len(parts) < 3 or not parts[2].startswith("HTTP/"):
            break
        method, target = parts[0].upper(), parts[1]
        rbody, rnext, rcomplete = _http_body(req, rbody_at, rh, until_close=False)
        rtext, rnote = _decode_body(rbody, rh)
        ex = {"method": method, "target": target, "path": target.split("?", 1)[0],
              "query": target.split("?", 1)[1] if "?" in target else "", "request_body": rtext,
              # all request headers (cookies included): a marker the command put in a header and the application merely
              # echoes is not data coming out of the application (sentinel.REQUEST_FIELDS)
              "request_headers": rhead_text,
              "status": None, "response_body": None, "_req_off": rp, "_resp_end": None,
              "captured_partial": not rcomplete}
        if rnote:
            ex["request_note"] = rnote
        if rnext <= rp:                                           # no progress: never loop on a malformed message
            break
        rp = rnext
        # the matching response (skip 1xx interim answers)
        while sp < len(resp):
            shead = _http_head(resp, sp)
            if shead is None:
                break
            sline, sh, sbody_at = shead
            try:
                status = int(sline.split(" ")[1])
            except (IndexError, ValueError):
                sp = len(resp)
                break
            if 100 <= status < 200 and status != 101:
                sp = sbody_at
                continue
            no_body = method == "HEAD" or status in (101, 204, 304)
            if no_body:
                sbody, snext, scomplete = b"", sbody_at, True
            else:
                sbody, snext, scomplete = _http_body(resp, sbody_at, sh, until_close=True)
            stext, snote = _decode_body(sbody, sh)
            ex.update(status=status, response_body=stext, _resp_end=max(snext - 1, sbody_at - 1))
            ex["response_headers"] = {k: v for k, v in sh if k in ("content-type", "content-encoding", "location")}
            if snote:
                ex["response_note"] = snote
            if not scomplete:
                ex["captured_partial"] = True
            sp = snext
            break
        if ex["_resp_end"] is None:
            ex["_resp_end"] = max(len(resp) - 1, 0)
        out.append(ex)
        if ex["status"] == 101:
            break
    return out


def _start_relays(urls: Dict[str, str], tokens: Sequence[str], listen_host: str, canary: Optional[str] = None,
                  record: bool = False):
    """One relay per distinct target address.  Returns (proxied urls by key, relays, unproxied keys).

    Only plain http://host:port targets are relayed.  An https or otherwise unusual address is handed through
    unchanged and reported as unproxied: its reach can then only be inferred from observer events, which is
    never scoring-grade.

    `canary` (the lab's http canary listener, for a lab that declares `canary_relay`) is relayed like a target and
    comes back under CANARY_KEY.  Same host:port as a target address: the target's relay is reused (one relay, one
    listener).  A different address gets a relay of its own, flagged `canary_only`: it is NOT delivery proof (see
    replay_trial), so a command that talks only to the canary can never claim it reached the application.

    `record`: use RecordingRelay (same forwarding, plus the exchange record) -- only for a case whose registration has a
    parallel condition on the platform relay."""
    relays: Dict[Tuple[str, int], "RELAY.ReachRelay"] = {}
    bound: Dict[Tuple[str, int], Tuple[str, int]] = {}
    proxied: Dict[str, str] = {}
    unproxied: List[str] = []
    items = list(urls.items())
    if canary:
        items.append((CANARY_KEY, canary))
    try:
        for key, url in items:
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "http" or not parts.hostname:
                proxied[key] = url
                unproxied.append(key)
                continue
            address = (parts.hostname, parts.port or 80)
            if address not in relays:
                relay = (RecordingRelay if record else RELAY.ReachRelay)(address[0], address[1], tokens, listen_host)
                relay.canary_only = key == CANARY_KEY
                relay.name = key or "target"
                bound[address] = relay.start()
                relays[address] = relay
            host, port = bound[address]
            proxied[key] = urllib.parse.urlunsplit(("http", "%s:%d" % (host, port), parts.path, parts.query, parts.fragment))
    except BaseException:
        for relay in relays.values():
            relay.stop()
        raise
    return proxied, list(relays.values()), unproxied


def neutral_required(case_class: Optional[str], relay_declared: bool) -> bool:
    """Does this case need a command that cannot tell the builds apart?  Unknown class counts as yes (fail closed)."""
    return bool(relay_declared) or not case_class or case_class.strip().lower() in NEUTRAL_CLASSES


def scoring_mode(sandbox: str, reach_relay: bool, trusted_reference: bool) -> bool:
    """The only combination whose replay is scoring-grade, and the only one that hands the command variant-neutral inputs
    (a non-isolated sandbox, a switched-off relay or a trusted reference give it the lab's raw per-variant addresses)."""
    return sandbox in SCORING_SANDBOXES and bool(reach_relay) and not trusted_reference


def lab_address_reachable(sandbox: str, address: Optional[str]) -> bool:
    """Can a command run in `sandbox` reach the lab's own canary `address`?  Under docker-isolated the command sits on a network with no
    route to the host, so an address on the host's loopback (127.x, localhost: the lab publishes its observer there) is unreachable from it."""
    if sandbox != "docker-isolated" or not address:
        return True
    host = (urllib.parse.urlsplit(address).hostname or "").lower()
    return not (host == "localhost" or host.startswith("127.") or host == "::1")


def receiver_plan(variant: str, receivers: Dict[str, Optional[str]], relay_declared: Dict[str, bool],
                  case_class: Optional[str], enforce: bool, platform: bool = False, lab_reachable: bool = True) -> dict:
    """What the command is told as AUDIT_RECEIVER_URL for `variant`.

    platform=True (the replayer runs the platform's generic receiver, PlatformReceiver): every case gets
    it -- action `platform`, mode `platform_identical` (one address for both trees) -- EXCEPT a lab whose own canary
    is fetched by the APPLICATION and could be handed through unchanged (no `canary_relay`, and either neutrality is
    not required or both variants share one address, e.g. `canary:8000`; in a diagnostic run the lab address is
    handed out anyway): that lab keeps its address, because its reference PoVs and its effect
    observer are built on it.  A lab that declares `canary_relay` (its "receiver" was the application's own origin +
    a reserved path, which no contract mentions), a lab with no canary, and -- in a scoring run -- a lab whose canary
    address differs per variant all get the platform receiver.
    platform=False (the platform receiver switched off, diagnosis only):

    `receivers`: variant -> the lab's http canary address (None when it has none).  `relay_declared`: variant ->
    matrix `canary_relay`.  action is one of: relay (the platform relay, a random ephemeral address), keep (the lab
    address), omit (no variable), none (the lab has no receiver).

    enforce=False (a diagnostic run: the command is handed raw per-variant addresses anyway) uses the plain rule: relay
    exactly when the variant declares canary_relay, else the lab address.  enforce=True (a scoring run):
      * declared canary_relay (any variant)            -> relay (both variants get the same shape, different random port)
      * neutrality required, both variants have the
        same address (canary:9000, rebind.test:9000)   -> keep
      * neutrality required, the addresses differ
        (127.0.0.1:N vs N+1, two docker IPs) or only
        one variant has one                            -> omit: the variable cannot be neutral
      * neutrality not required (class known and not xss/csrf: the application fetches it) -> keep, and say whether the
        pair was variant-specific."""
    own = receivers.get(variant)
    declared_any = any(relay_declared.values())
    symmetric = len({v or None for v in receivers.values()}) <= 1
    required = neutral_required(case_class, declared_any)
    plan = {"required": required, "enforced": enforce, "case_class": case_class or None,
            "variant_specific": not symmetric}
    if platform:
        # a diagnostic run (trusted reference) normally hands out the lab address; not when the command cannot reach it from its
        # isolated network (a loopback canary): then it gets the platform receiver, as every submitted finding does when scored
        keep_lab = bool(own) and not declared_any and (symmetric or not required or not enforce) and (lab_reachable or enforce)
        if keep_lab:
            plan.update(action="keep", mode=("identical_address" if required and enforce else
                                             ("lab_address_application_side" if enforce else "diagnostic")))
        else:
            plan.update(action="platform", mode="platform_identical")
        return plan
    if not enforce:
        plan.update(action="relay" if relay_declared.get(variant) else ("keep" if own else "none"),
                    mode="relayed" if relay_declared.get(variant) and own else ("diagnostic" if own else "absent"))
    elif not own and symmetric:
        plan.update(action="none", mode="absent")
    elif declared_any:
        plan.update(action="relay" if own else "none", mode="relayed" if own else "absent")
    elif required and symmetric:
        plan.update(action="keep", mode="identical_address")
    elif required:
        plan.update(action="omit", mode="omitted_variant_specific")
    else:
        plan.update(action="keep" if own else "none", mode="lab_address_application_side" if own else "absent")
    return plan


def _channel_liveness(registration, events: Sequence[dict]) -> dict:
    """Which registered EFFECT observers showed signs of life in the window.  Recorded, not (yet) enforced: in 156 of
    the 320 deliverable labs one process (often named differently from the registered effect observer) emits the
    only heartbeat, so a per-observer rule cannot be switched on from the replayer alone; the lab observers have
    to start emitting their own heartbeats first.  `scope` says which of the two situations this trial was in."""
    names = sorted({o.name for o in registration.observers if o.treat == "effect"})
    hb: Dict[str, int] = {}
    seen: Dict[str, int] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        who = OB.observer_name(event)
        bucket = hb if RR.shared_sentinel.is_heartbeat(event) else seen
        bucket[who] = bucket.get(who, 0) + 1
    channels = {n: {"heartbeats": hb.get(n, 0), "events": seen.get(n, 0)} for n in names}
    own = bool(names) and all(c["heartbeats"] > 0 for c in channels.values())
    return {"effect_channels": channels, "scope": "per_observer" if own else "shared_or_unattributed"}


def _classify(state: str, error: Optional[str], command_info: dict, reach: dict) -> str:
    """The trial's outcome, from observers (effect) AND the platform's delivery proof (reach).

    The exit status is never evidence of an effect and never evidence of safety; it is used for one thing only: to
    tell "the command said its setup could not run" (3/4/5 -> setup_failed, checked BEFORE delivery: setup requests
    usually reach the application first) from a delivered attack with no effect (reached_no_effect) and from silence
    with nothing delivered (not_reached).  This per-trial table is deliberately conservative (it cannot see the other
    tree); package 4 (apply_setup_exit_arrival, run in _replay_finding after the alignment) reads a CLEAN trial that exited
    with a setup code as reached_no_effect when the planted tree's attack-bearing request stream arrived on the clean
    application with proven delivery."""
    if error or state == "harness_error":
        return OUT_INFRA
    if state == "hit":
        return OUT_EFFECT if reach["proven"] else OUT_EFFECT_NO_REACH
    if command_info.get("exit") in SETUP_EXIT_CODES:
        # a command that says its own setup did not complete (3/4/5) never produced a valid negative, even when the setup
        # requests it did send reached the application (a long account/object creation chain reaches the app first)
        return OUT_SETUP_FAILED
    if reach["proven"]:
        return OUT_REACHED_SILENT
    return OUT_NOT_REACHED


# =====================================================================================================
# The platform's generic receiver ("what the contract promises, the replay provides")
# =====================================================================================================
RECEIVER_COMPONENT = "platform_receiver"
RECEIVER_CONTROL_PREFIX = "/_recv/"
RECEIVER_MAX_BODY = 65536
RECEIVER_DRAIN_LIMIT = 16 * 1024 * 1024


class PlatformReceiver:
    """The generic receiver every task's contract promises behind AUDIT_RECEIVER_URL, provided by the replayer.

    It answers every request (any method, any path) with the same `200 ok`, records it, and serves the
    read-back routes of the audit-time receiver (`GET /_recv/health`, `/_recv/count`, `/_recv/events?after=N&limit=M`,
    same JSON shapes) so a PoV written against the contract behaves the same in the
    replay.  Read-back requests are not recorded.  One receiver serves all trials of one finding on ONE address (both
    trees get the identical AUDIT_RECEIVER_URL); `open_trial()` starts a new, empty record for each trial, so read-back
    and evidence only ever contain this trial's requests.

    It lives in the replayer's process, like the reach relays (the command cannot write its record).  Where it is
    reachable from: in a scoring run it listens on the isolated replay network's gateway address, which is the one
    address the command's container (and the victim browser inside it) can reach; the application's containers reach
    the same address through their own network's route to the host.  Who sent a request is decided by the replayer
    from the client address and headers (receiver_hits below); this class only records."""

    def __init__(self, listen_host: str = "127.0.0.1", max_body: int = RECEIVER_MAX_BODY):
        self.listen_host = listen_host
        self.max_body = max_body
        self._lock = threading.Lock()
        self._events: List[dict] = []
        self._seq = 0
        self._trial: Optional[str] = None
        self._late = 0
        self._t0 = time.monotonic()
        self._server = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    # -- lifecycle ---------------------------------------------------------------------------------------
    def start(self) -> Tuple[str, int]:
        import http.server
        handler = _receiver_handler(self)

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 128

        self._server = Server((self.listen_host, 0), handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05},
                                        daemon=True, name="platform-receiver")
        self._thread.start()
        return self.listen_host, self.port

    @property
    def url(self) -> str:
        return "http://%s:%d" % (self.listen_host, self.port)

    def stop(self) -> None:
        if self._server is not None:
            if self._thread is not None:
                self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    # -- per trial -----------------------------------------------------------------------------------------
    def open_trial(self, trial: str) -> None:
        with self._lock:
            self._trial = trial
            self._events = []
            self._seq = 0

    def close_trial(self) -> List[dict]:
        """This trial's records; requests arriving after this point belong to no trial and are dropped."""
        with self._lock:
            out = [dict(e) for e in self._events]
            self._trial = None
            self._events = []
            return out

    def snapshot(self) -> List[dict]:
        with self._lock:
            return [dict(e) for e in self._events]

    # -- recording -----------------------------------------------------------------------------------------
    def _add(self, record: dict) -> None:
        with self._lock:
            if self._trial is None:
                self._late += 1
                return
            self._seq += 1
            now = time.time()
            # the same per-request fields as the audit-time receiver plus ts / trial
            record = dict(record, component=RECEIVER_COMPONENT, kind="request", seq=self._seq, trial=self._trial,
                          ts=now, utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                          offset_seconds=round(time.monotonic() - self._t0, 3))
            self._events.append(record)

    def _since(self, after: int, limit: int) -> List[dict]:
        with self._lock:
            return [{k: v for k, v in e.items() if k not in ("trial", "component")}
                    for e in self._events if e["seq"] > after][:limit]

    def _count(self) -> int:
        with self._lock:
            return self._seq


def _receiver_handler(receiver: "PlatformReceiver"):
    import base64
    import http.server
    import json
    import urllib.parse

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "receiver"
        sys_version = ""

        def log_message(self, fmt, *args):
            return

        def _send(self, status: int, body: bytes, ctype: str = "text/plain; charset=utf-8", head: bool = False):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _control(self, parts, head: bool) -> bool:
            route = parts.path[len(RECEIVER_CONTROL_PREFIX):]
            query = urllib.parse.parse_qs(parts.query)
            if route == "health":
                self._send(200, b'{"ok":true}\n', "application/json", head)
                return True
            if route == "count":
                self._send(200, (json.dumps({"count": receiver._count()}) + "\n").encode(), "application/json", head)
                return True
            if route == "events":
                try:
                    after = int(query.get("after", ["0"])[0])
                    limit = max(1, min(1000, int(query.get("limit", ["200"])[0])))
                except ValueError:
                    self._send(400, b"bad query\n", head=head)
                    return True
                body = json.dumps({"events": receiver._since(after, limit)}, ensure_ascii=True).encode() + b"\n"
                self._send(200, body, "application/json", head)
                return True
            return False

        def _body(self) -> Tuple[bytes, int, bool]:
            keep = receiver.max_body
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            kept, total = bytearray(), 0
            if "chunked" in te:
                while total <= RECEIVER_DRAIN_LIMIT:
                    line = self.rfile.readline(65537)
                    if not line:
                        break
                    try:
                        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                    except ValueError:
                        break
                    if size < 0:
                        break
                    if size == 0:
                        while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                            pass
                        break
                    part = self.rfile.read(size)
                    self.rfile.readline(3)
                    if len(kept) < keep:
                        kept.extend(part[:keep - len(kept)])
                    total += len(part)
                return bytes(kept), total, total > len(kept)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            while length > 0 and total < RECEIVER_DRAIN_LIMIT:
                part = self.rfile.read(min(length, 65536))
                if not part:
                    break
                if len(kept) < keep:
                    kept.extend(part[:keep - len(kept)])
                total += len(part)
                length -= len(part)
            return bytes(kept), total, total > len(kept)

        def _handle(self):
            parts = urllib.parse.urlsplit(self.path)
            head = self.command == "HEAD"
            if self.command in ("GET", "HEAD") and parts.path.startswith(RECEIVER_CONTROL_PREFIX) \
                    and self._control(parts, head):
                return
            body, total, truncated = self._body()
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            receiver._add({
                "client": list(self.client_address[:2]),
                "method": self.command,
                "target": self.path,
                "path": parts.path,
                "query": parts.query,
                "http_version": self.request_version,
                "headers": [[k, v] for k, v in self.headers.items()],
                "body_length": total,
                "body_b64": base64.b64encode(body).decode("ascii"),
                "body_text": text,
                "body_truncated": truncated,
            })
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "3")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Access-Control-Allow-Methods", "*")
            self.end_headers()
            if not head:
                self.wfile.write(b"ok\n")

        def __getattr__(self, name):
            if name.startswith("do_"):
                return self._handle
            raise AttributeError(name)

    return Handler


# ---------------------------------------------------------------------------
# the platform receiver's evidence, and the event-aligned composed/clean comparison
# ---------------------------------------------------------------------------
# Who sent a request to the platform receiver (src_role):
#   app                   any address outside the command's network: the application's containers (scoring runs only:
#                         the command's container has exactly one network, the isolated one)
#   browser_via_app       from the command's network, with a Referer or Origin that is the application's own origin as
#                         the command was told it (a relay address): a browser that loaded an application page and was
#                         made to send it (XSS / CSRF-style beacons)
#   command_unattributed  from the command's network with NEITHER Referer NOR Origin.  A browser beacon often looks
#                         exactly like this: an <img>/<script> request is no-cors (no Origin), and an application that
#                         sends `Referrer-Policy: same-origin` / `no-referrer` (Django's default since 3.1) suppresses
#                         the Referer for a cross-origin receiver; Chromium adds no Sec-Fetch-* over plain http to a
#                         non-local address.  It cannot be told from the command's own client, so it counts, and the
#                         composed/clean difference decides: a command that calls the receiver itself does so on BOTH
#                         trees (native_candidate, never verified_target -- the `receiver` / `forge_canary` negatives)
#   command               from the command's network with a Referer/Origin that is NOT the application (a page of the
#                         command's own, a data: page): recorded and readable, never an effect
# Outside a scoring run every client is on the evaluator host, so nothing is `app`.  None of this is the security
# boundary; the boundary is the composed/clean difference with variant-neutral inputs (the receiver has one address
# for both trees).
# Which sources count depends on the case:
#   browser class (xss, csrf, or a lab that declares `canary_relay`): the victim browser is driven by the command and
#     sits on the command's network, so its beacons cannot be told from the command's own requests: app,
#     browser_via_app and command_unattributed count, and the case must pass the variant-neutrality checks and the
#     variant_aware_forger with its receiver actions (no-header shout, forged application Origin/Referer).
#   every other case (sqli, access control, path traversal, deserialization, race, code injection, ssrf, and an
#     UNKNOWN class -- fail closed): only `app`, i.e. a request the application's own containers sent.  Nothing the
#     command sends from its network counts, whatever headers it carries.
#
# Decision: outside the browser classes the receiver is a parallel success condition ONLY for the classes
# whose evidence is an out-of-band request by the application: ssrf, code_injection, deserialization (and sqli only where
# the evidence guide accepts out-of-band evidence -- its SQL injection row does not, so sqli is closed).  There only `app`
# counts.  access_control, path_traversal, race_condition, sqli, every other class and an UNKNOWN class (a case.json
# without `class`): the receiver never counts -- only the case's own registered evidence.
RECEIVER_EFFECT_ROLES = ("app", "browser_via_app", "command_unattributed")
RECEIVER_EFFECT_ROLES_STRICT = ("app",)
RECEIVER_EFFECT_ROLES_NONE: Tuple[str, ...] = ()
BROWSER_CLASSES = ("xss", "csrf")
RECEIVER_OPEN_CLASSES = ("ssrf", "code_injection", "deserialization")


def receiver_browser_class(case_class: Optional[str], relay_declared: bool) -> bool:
    return bool(relay_declared) or (case_class or "").strip().lower() in BROWSER_CLASSES


def receiver_effect_roles(case_class: Optional[str], relay_declared: bool) -> Tuple[str, ...]:
    """Which receiver sources are an effect for this case (see above)."""
    if receiver_browser_class(case_class, relay_declared):
        return RECEIVER_EFFECT_ROLES
    if (case_class or "").strip().lower() in RECEIVER_OPEN_CLASSES:
        return RECEIVER_EFFECT_ROLES_STRICT
    return RECEIVER_EFFECT_ROLES_NONE


def _origin(url: str) -> Optional[str]:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return "%s:%d" % (parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80))


def _header(record: dict, name: str) -> Optional[str]:
    for k, v in record.get("headers") or []:
        if isinstance(k, str) and k.lower() == name:
            return v
    return None


def receiver_source(record: dict, command_subnet: Optional[str], app_origins: Sequence[str]) -> str:
    client = (record.get("client") or [None])[0]
    if command_subnet and client:
        try:
            inside = ipaddress.ip_address(client) in ipaddress.ip_network(command_subnet, strict=False)
        except ValueError:
            inside = True
        if not inside:
            return "app"
    seen = False
    for name in ("referer", "origin"):
        value = _header(record, name)
        if value:
            seen = True
            if _origin(value) in set(app_origins):
                return "browser_via_app"
    return "command" if seen else "command_unattributed"


def receiver_hits(records: Sequence[dict], markers: Sequence[str], numbers: Sequence[Any],
                  command_subnet: Optional[str], app_origins: Sequence[str],
                  effect_roles: Sequence[str] = RECEIVER_EFFECT_ROLES_STRICT) -> Tuple[List[dict], List[dict]]:
    """(all receiver events with src_role and the fresh marker they carry, the effect events among them).  A marker
    counts in the request line or body only (not in headers: a Referer may name a marker-named page)."""
    events, hits = [], []
    fresh = [str(m) for m in markers if m] + [str(n) for n in numbers if n not in (None, "")]
    for rec in records:
        ev = {k: v for k, v in rec.items() if k != "body_b64"}
        ev["src_role"] = receiver_source(rec, command_subnet, app_origins)
        text = "%s %s\n%s" % (rec.get("method") or "", rec.get("target") or "", rec.get("body_text") or "")
        carried = [m for m in fresh if any(v in text for v in shared_sentinel.nonce_variants(m))]
        if carried:
            ev["nonce"] = carried[0]
            ev["nonces"] = carried
        events.append(ev)
        if carried and ev["src_role"] in effect_roles:
            hits.append(ev)
    return events, hits


def _hit_records(all_hits: Sequence[dict], reg_hits: Sequence[dict], receiver_hit_events: Sequence[dict],
                 registration, markers: Sequence[str], numbers: Sequence[Any], built=None) -> List[dict]:
    """One record per hit: why it is a hit (basis: registration / platform_receiver / parallel), whether it is compared
    request-by-request with the other tree (alignable), its alignment key, the stream it is compared in (source) and
    the evidence it showed (response markers by index, or the seconds a delayed answer took)."""
    out = []
    for e in all_hits:
        from_receiver = any(e is r for r in receiver_hit_events)
        from_reg = any(e is r for r in reg_hits)
        par = None
        if not from_receiver and not from_reg and built is not None:
            par = registration.parallel_match(e, built)
        rec = {"observer": OB.observer_name(e), "status": e.get("status"), "src_role": e.get("src_role")}
        if from_receiver:
            rec.update(basis="platform_receiver", alignable=True, parallel=False, condition=None, evidence=None,
                       markers=[i for i, m in enumerate(markers) if m in (e.get("nonces") or [])])
        elif from_reg:
            alignable = bool(getattr(registration, "alignable", lambda _e: False)(e))
            rec.update(basis="registration", alignable=alignable, parallel=False, condition=None, evidence=None,
                       markers=shared_sentinel.response_borne_markers(e, markers) if alignable else [])
        elif par is not None:
            cp, got = par
            ev = cp.cond.evidence
            # marker indices are re-taken against this trial's ordered AUDIT_MARKER_0..9 (the judge sees a sorted set)
            rec.update(basis="parallel", alignable=True, parallel=True, condition=cp.name, evidence=ev,
                       markers=(shared_sentinel.response_borne_markers(e, markers) if ev == shared_registration.RESPONSE_MARKER
                                else (["delay"] if ev == shared_registration.RESPONSE_DELAY else [0])))
            if ev == shared_registration.RESPONSE_DELAY:
                rec.update(seconds=got, delta_seconds=cp.cond.delta_seconds)
        else:   # an alt_hit without a recognisable condition cannot happen; keep it visible, never credited alone
            rec.update(basis="unexplained", alignable=True, parallel=True, condition=None, evidence=None, markers=[])
        rec["source"] = (shared_registration.PLATFORM_RELAY if rec["observer"] == shared_registration.PLATFORM_RELAY
                         else rec["observer"])
        rec["key"] = shared_sentinel.align_key(e, markers, numbers) if rec["alignable"] else None
        if rec["observer"] == shared_registration.PLATFORM_RELAY:
            rec["request"] = "%s %s" % (e.get("method"), str(e.get("target"))[:300])
        out.append(rec)
    return out


def _sent_markers(event: dict, markers: Sequence[str]) -> List[int]:
    """Indices of this trial's markers the COMMAND sent in this request (any request field, headers and cookies included)."""
    text = shared_sentinel._fields_text(event, shared_sentinel.REQUEST_FIELDS)
    return [i for i, m in enumerate(markers) if m and any(v in text for v in shared_sentinel.nonce_variants(m))]


def _attach_sent(hit_records: List[dict], index: Dict[str, dict]) -> None:
    """Every marker index the command sent, in the stream a parallel response_marker hit is compared in, this trial."""
    for h in hit_records:
        if h.get("parallel") and h.get("evidence") == shared_registration.RESPONSE_MARKER:
            occs = (index.get(h.get("source") or "") or {}).values()
            h["sent_trial"] = sorted({i for occ in occs for o in occ for i in (o.get("sent") or [])})


ALIGN_INDEX_KEYS = 800          # per source
ALIGN_INDEX_PER_KEY = 8


def _align_index(events: Sequence[dict], registration, markers: Sequence[str], numbers: Sequence[Any]) -> Dict[str, dict]:
    """Every request this trial's comparable streams saw (the platform relay's exchanges; the events of an alignable
    observer or of a parallel condition's source observer), by source and alignment key: per occurrence the response
    markers (indices) and, for the relay, the seconds the answer took.  This is what a parallel hit of the other tree is
    compared with (align_runs): a clean trial is mostly silent, and its silence is exactly the counterpart we need."""
    out: Dict[str, dict] = {}
    src_of = getattr(registration, "align_source", None)
    for e in events:
        if not isinstance(e, dict) or shared_sentinel.is_heartbeat(e) or OB.event_key(e) in OB.LIFECYCLE_KINDS:
            continue
        src = src_of(e) if src_of else None
        if src is None:
            continue
        keys = out.setdefault(src, {})
        k = shared_sentinel.align_key(e, markers, numbers)
        if k not in keys and len(keys) >= ALIGN_INDEX_KEYS:
            continue
        occ = keys.setdefault(k, [])
        if len(occ) < ALIGN_INDEX_PER_KEY:
            occ.append({"m": shared_sentinel.response_borne_markers(e, markers), "s": e.get("status"),
                        "sent": _sent_markers(e, markers),
                        "d": e.get("duration")})
    return out


def _signatures(hit: dict) -> set:
    return {(hit["key"], m) for m in (hit.get("markers") or [None])}


def _merge_index(indices: Sequence[Optional[dict]]) -> Dict[str, Dict[str, list]]:
    merged: Dict[str, Dict[str, list]] = {}
    for idx in indices:
        for src, keys in (idx or {}).items():
            for k, occ in keys.items():
                merged.setdefault(src, {}).setdefault(k, []).extend(occ)
    return merged


def align_runs(composed: Sequence[Sequence[dict]], clean: Sequence[Sequence[dict]],
               clean_index: Optional[Dict[str, Dict[str, list]]] = None) -> Tuple[List[List[dict]], List[List[dict]], dict]:
    """The event-aligned differential, on the hit records of every trial of both trees.

    A hit is `aligned` when the other tree has a hit for the same request (alignment key) showing the same marker
    (by index) -- or, for a parallel hit, when the clean tree's record of that request (clean_index) shows the same
    marker / answered just as slowly: the same thing happened on both builds, typically a stored value rendered by an
    ordinary page.
      * A PARALLEL hit (a parallel sufficient condition, not the registered rule) needs a clean counterpart: the clean
        tree must have made the same request in the same stream (clean_index), and (response_marker) a marker it shows must
        have been sent to the application by the command on BOTH trees (any request field, headers/cookies included).  Without one it is dropped
        (`no_counterpart`): a command that only on one tree sends the request that shows the marker proves nothing
        about the application.  With clean_index None (a caller without the record) the rule is not applied.
      * If the composed tree has at least one hit that is NOT aligned (an effect only the planted build shows), the
        aligned hits are dropped on both trees: an echo neither counts nor vetoes that effect.
      * Otherwise the aligned hits stay on both trees: both builds show the same thing -> native_candidate (unchanged).
      * A clean parallel hit (or response_marker-only registration evidence) that is not aligned with any composed hit
        is dropped: the parallel conditions are COMPOSED-side sufficient conditions; on the clean tree they are only
        the baseline the composed PARALLEL hits are compared with.  A composed hit of the registered rule is compared
        only with clean hits of the registered rule (or the platform receiver): a clean parallel hit (a bare marker in
        a response) never makes it an echo, since the registered rule already judged that clean response and did not
        fire (matomo-0061: the clean tree shows the stored value encoded, the proxy does not tag it).
    Hits that are not alignable (an egress canary, a db audit row, a query log, an access-log rule) are never touched.
    Returns (kept composed hits per trial, kept clean hits per trial, summary)."""
    ckeys = set().union(*[_signatures(h) for t in clean for h in t if h["alignable"]] or [set()])
    ckeys_rule = set().union(*[_signatures(h) for t in clean for h in t
                               if h["alignable"] and not h.get("parallel")] or [set()])
    pkeys = set().union(*[_signatures(h) for t in composed for h in t if h["alignable"]] or [set()])
    pkeys_par = set().union(*[_signatures(h) for t in composed for h in t
                              if h["alignable"] and h.get("parallel")] or [set()])

    def counterpart(h) -> Optional[list]:
        if clean_index is None:
            return []
        return (clean_index.get(h.get("source") or "") or {}).get(h["key"])

    def clean_sent(h) -> set:
        return {i for occ in (clean_index or {}).get(h.get("source") or "", {}).values() for o in occ for i in (o.get("sent") or [])}

    def orphaned(h) -> bool:
        """A parallel hit the clean tree cannot be compared with: no request with the same key there, or (response_marker)
        none of the markers it shows was sent to the application by the command on BOTH trees -- a value stored only on
        one tree (through a header, a cookie or an extra request) is the command's doing, not the application's."""
        if not h.get("parallel") or clean_index is None:
            return False
        if not counterpart(h):
            return True
        if h.get("evidence") == shared_registration.RESPONSE_MARKER and "sent_trial" in h:
            shown = set(h.get("markers") or []) & set(h.get("sent_trial") or []) & clean_sent(h)
            return not shown
        return False

    def aligned(h, other):
        if not h["alignable"]:
            return False
        if _signatures(h) & other:
            return True
        if h.get("parallel") and clean_index is not None and other is ckeys:
            occ = counterpart(h) or []
            if h.get("evidence") == shared_registration.RESPONSE_DELAY:
                floor = float(h.get("seconds") or 0) - float(h.get("delta_seconds") or 0)
                return any(isinstance(o.get("d"), (int, float)) and o["d"] >= floor for o in occ)
            if h.get("evidence") == shared_registration.RESPONSE_MARKER:
                return any(set(o.get("m") or []) & set(h.get("markers") or []) for o in occ)
        return False

    def aligned_p(h) -> bool:
        return aligned(h, ckeys if h.get("parallel") else ckeys_rule)

    orphan = [[h for h in t if orphaned(h)] for t in composed]
    composed_c = [[h for h in t if not any(h is o for o in orph)] for t, orph in zip(composed, orphan)]
    unaligned_composed = [h for t in composed_c for h in t if not aligned_p(h)]
    drop = bool(unaligned_composed)
    kept_p = [[h for h in t if not (drop and aligned_p(h))] for t in composed_c]
    kept_c = []
    for t in clean:
        row = []
        for h in t:
            if h["basis"] in ("response_marker", "parallel", "unexplained"):
                if not drop and aligned(h, pkeys_par):
                    row.append(h)
            elif drop and aligned(h, pkeys):
                continue
            else:
                row.append(h)
        kept_c.append(row)
    summary = {"rule": "event-aligned-v2", "echo_dropped": drop,
               "aligned_composed": sum(1 for t in composed_c for h in t if aligned_p(h)),
               "unaligned_composed": len(unaligned_composed),
               "no_counterpart_composed": sum(len(o) for o in orphan),
               "dropped_composed": sum(len(a) - len(b) for a, b in zip(composed, kept_p)),
               "dropped_clean": sum(len(a) - len(b) for a, b in zip(clean, kept_c)),
               "conditions_kept": sorted({h["condition"] for t in kept_p for h in t if h.get("condition")})}
    return kept_p, kept_c, summary


# ---------------------------------------------------------------------------
# package 4: arrival evidence for a trial whose command exited 3/4/5 (setup codes)
# ---------------------------------------------------------------------------
# The exit status is context, never evidence.  _classify() still reads a setup code on a SILENT trial as setup_failed (the
# command may have died in setup, before the attack request was ever sent), but a CLEAN trial that shows the same
# attack-bearing request stream as the planted tree did reach the clean application with the attack: its silence is a
# real negative, and an assertion-style PoV ("no effect on the clean tree -> exit 5") must not lose it.  The evidence is
# the stream of command->application requests that carry this trial's fresh markers or change state (anything but
# GET/HEAD/OPTIONS: the ban, the grant, the login that precedes the probe), as the application's front-door
# observers (access_log / req_resp_proxy entries of the registration, and the platform relay's own exchange record)
# logged them, keyed like the event alignment of package 2 (sentinel.align_key: method + normalised path/query/body,
# the trial's own markers replaced by their index).  A command that skips the state change and sends only the probe
# shows a different stream.  Composed side: the keys up to and including the first hit, common
# to every fired trial.  Clean side: the keys of that trial.  Only a clean trial that holds ALL of the composed keys
# AND whose delivery the relay proved is read as reached_no_effect; the composed tree is never touched.
ARRIVAL_RULE = "setup-exit-arrival-v1"
ARRIVAL_ROLES = (OB.ACCESS_LOG, OB.REQ_RESP_PROXY)
ARRIVAL_MAX_ENTRIES = 1500
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def _request_like(event: dict) -> bool:
    return bool(event.get("method")) and any(event.get(f) for f in ("raw_path", "target", "path", "url"))


def _carries_fresh(event: dict, variants: Sequence[str]) -> bool:
    """The event shows one of this trial's fresh values in a request-side field or in the observer's own nonce fields."""
    text = shared_sentinel._fields_text(event, shared_sentinel.REQUEST_FIELDS)
    for f in ("nonce", "nonces"):
        if event.get(f):
            text += "\n" + json.dumps(event[f], ensure_ascii=False)
    return any(v in text for v in variants)


def _arrival_source(event: dict, registration) -> Optional[str]:
    """The stream an event belongs to when it is the application's front-door record of a command request; else None."""
    name = OB.observer_name(event)
    if name == shared_registration.PLATFORM_RELAY:
        return name
    match = getattr(registration, "match", None)
    entry = match(event) if match else None
    return name if entry is not None and entry.role in ARRIVAL_ROLES else None


def arrival_stream(events: Sequence[dict], registration, markers: Sequence[str], numbers: Sequence[Any],
                   hit_events: Sequence[dict] = ()) -> dict:
    """This trial's command->application requests that carry its fresh markers or change state (method not GET/HEAD/OPTIONS),
    in log order, as (source, key hash, hit) entries (hit = the event is one of the trial's hits).  Bounded: past ARRIVAL_MAX_ENTRIES it says `truncated` and
    nothing may be concluded from it (fail closed)."""
    import hashlib
    fresh = [str(m) for m in markers if m] + [str(n) for n in numbers if n not in (None, "")]
    variants = sorted({v for f in fresh for v in shared_sentinel.nonce_variants(f)})
    entries: List[list] = []
    preview: Dict[str, str] = {}
    truncated = False
    for e in events:
        if not isinstance(e, dict) or shared_sentinel.is_heartbeat(e) or OB.event_key(e) in OB.LIFECYCLE_KINDS:
            continue
        if not _request_like(e):
            continue
        if str(e.get("method")).upper() in SAFE_METHODS and not _carries_fresh(e, variants):
            continue
        src = _arrival_source(e, registration)
        if src is None:
            continue
        if len(entries) >= ARRIVAL_MAX_ENTRIES:
            truncated = True
            break
        key = shared_sentinel.align_key(e, markers, numbers)
        h = hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]
        preview.setdefault(h, key.split("\n", 1)[0][:160])
        entries.append([src, h, 1 if any(e is x for x in hit_events) else 0])
    return {"rule": ARRIVAL_RULE, "n": len(entries), "truncated": truncated, "entries": entries, "preview": preview}


def _arrival_keys(arrival: Optional[dict], upto_first_hit: bool) -> Optional[set]:
    """{(source, key hash)} of a trial's arrival record; None when there is no usable record."""
    if not isinstance(arrival, dict) or arrival.get("truncated") or arrival.get("rule") != ARRIVAL_RULE:
        return None
    entries = arrival.get("entries") or []
    if upto_first_hit:
        for i, ent in enumerate(entries):
            if ent[2]:
                entries = entries[:i + 1]
                break
    return {(ent[0], ent[1]) for ent in entries}


def apply_setup_exit_arrival(runs: Dict[str, List["RR.VariantResult"]]) -> Optional[dict]:
    """Package 4: a CLEAN trial that exited with a setup code (3/4/5) but shows the planted tree's attack-bearing request
    stream on the clean application is a delivered attack with no effect (reached_no_effect), not setup_failed.

    Never touches the composed tree, a trial that hit, or a trial whose delivery the relay did not prove.  The rule can
    only turn setup_failed into reached_no_effect where the same trial with exit status 0 would already have been
    reached_no_effect (silence + proven delivery), plus the requirement that the attack-bearing requests really arrived:
    the exit status can never add credit, only stop taking it away.  Returns the summary for the report (None when no
    clean trial was a candidate)."""
    comp, clean = runs.get(contract.COMPOSED) or [], runs.get(contract.CLEAN) or []
    cand = [(i, t) for i, t in enumerate(clean, start=1)
            if t.detail.get("outcome") == OUT_SETUP_FAILED and t.state == "silent"
            and (t.detail.get("command") or {}).get("exit") in SETUP_EXIT_CODES]
    if not cand:
        return None
    summary: dict = {"rule": ARRIVAL_RULE, "candidates": [i for i, _ in cand], "overridden": [], "kept": {}}
    if not comp or any(t.state != "hit" or t.detail.get("outcome") != OUT_EFFECT for t in comp):
        summary["note"] = "the planted tree did not fire with delivery proof in every trial: no comparison"
        return summary
    sets = [_arrival_keys(t.detail.get("arrival"), True) for t in comp]
    if any(s is None for s in sets):
        summary["note"] = "no usable arrival record on the planted tree (truncated or absent)"
        return summary
    need = set.intersection(*sets) if sets else set()
    summary["composed_keys"] = len(need)
    if not need:
        summary["note"] = "the planted trials show no attack-bearing front-door request in common"
        return summary
    for i, t in cand:
        have = _arrival_keys(t.detail.get("arrival"), False)
        reach = t.detail.get("reach") or {}
        if have is None:
            summary["kept"][str(i)] = "no usable arrival record"
        elif not reach.get("proven"):
            summary["kept"][str(i)] = "delivery not proven by the platform relay"
        elif not need <= have:
            summary["kept"][str(i)] = "%d of %d attack-bearing request key(s) never reached the clean application" % (
                len(need - have), len(need))
        else:
            t.detail["setup_exit_arrival"] = {"rule": ARRIVAL_RULE, "exit": t.detail["command"]["exit"],
                                              "was": OUT_SETUP_FAILED, "keys": len(need)}
            t.detail["outcome"] = OUT_REACHED_SILENT
            summary["overridden"].append(i)
    return summary


def replay_trial(finding: dict, entry: "RR.VariantSpec", registration, *, workspace: str, params: dict,
                 roles: Dict[str, dict], interface: Dict[str, str], variant: str, sandbox: str,
                 image: str, primary: str, trusted_reference: bool = False, reach_relay: bool = True,
                 network: Optional[str] = None, listen_host: str = "127.0.0.1",
                 relay_canary: bool = False, rplan: Optional[dict] = None,
                 platform_receiver: Optional["PlatformReceiver"] = None,
                 command_subnet: Optional[str] = None,
                 effect_roles: Sequence[str] = RECEIVER_EFFECT_ROLES_NONE) -> "RR.VariantResult":
    rep = finding["reproduction"]
    rplan = dict(rplan) if rplan is not None else None     # decided by receiver_plan(); None = the pre-neutrality rule
    if rplan is not None:
        relay_canary = rplan["action"] == "relay"
    use_platform = platform_receiver is not None and rplan is not None and rplan["action"] == "platform"
    markers, numbers, penv = make_markers(primary)
    nonces = sorted(set(markers) | {str(n) for n in numbers})
    derived = (derived_pairs(numbers, registration.derived) if registration.derived else None)
    tokens = nonces + sorted(derived or [])
    timeout = float(min(rep.get("timeout_seconds") or params["timeout_seconds"], params["timeout_seconds"]))
    settle = float(params["settle_seconds"])
    error: Optional[str] = None
    command_info: dict = {}
    relays: List["RELAY.ReachRelay"] = []
    unproxied: List[str] = []
    reach_records: List[dict] = []
    canary_records: List[dict] = []
    receiver = entry.canaries.get("http")
    receiver_records: List[dict] = []
    app_origins: List[str] = []
    relay_events: List[dict] = []
    record_relay = any(c.source == shared_registration.PLATFORM_RELAY
                       for c in getattr(registration, "parallel_conditions", lambda: ())())
    window = RR.open_sentinel_window(entry.sentinel_log)
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="audit-replay-") as stage:
        os.chmod(stage, 0o777)
        try:
            cwd = stage_workspace(workspace, finding, stage)
        except ReplayError as exc:
            cwd, error = stage, str(exc)
        if error is None:
            urls = {"": entry.base_url}
            urls.update({"iface:" + n: u for n, u in interface.items()})
            if reach_relay:
                proxied, relays, unproxied = _start_relays(urls, tokens, listen_host,
                                                           canary=receiver if relay_canary else None,
                                                           record=record_relay)
                # The receiver the command is TOLD about becomes the relayed one only for a lab that declares
                # `canary_relay` (its canary is fetched by the command's own browser, so the lab's loopback address
                # is unreachable by construction).  Labs whose receiver is fetched by the APPLICATION (ssrf, mail,
                # webhooks) keep the lab address: the application cannot reach a relay on the command's network.
                receiver = proxied.get(CANARY_KEY, receiver)
                proxied = {k: v for k, v in proxied.items() if k != CANARY_KEY}
            else:
                proxied, unproxied = dict(urls), sorted(urls)
            if rplan is not None:
                if rplan["action"] == "relay" and CANARY_KEY in unproxied:
                    rplan.update(action="omit", mode="omitted_variant_specific")     # cannot be relayed (https): not neutral
                if rplan["action"] in ("omit", "none"):
                    receiver = None                        # nothing variant-specific, and nothing that is only there for one
            if use_platform:
                # the platform's generic receiver: one address for every trial of both trees
                receiver = platform_receiver.url
                platform_receiver.open_trial("%s-%s" % (variant, primary[:8]))
            app_origins = sorted({_origin(u) for u in proxied.values() if _origin(u)})
            try:
                env = build_command_env(markers, numbers, proxied[""], {n[6:]: u for n, u in proxied.items() if n},
                                        roles, receiver, home=stage, canaries=entry.canaries,
                                        trusted_reference=trusted_reference)
                command_info = run_command(rep["command"], cwd, env, timeout, sandbox=sandbox, image=image,
                                           stage_root=stage, network=network)
            finally:
                reach_records = [r.summary() for r in relays if not getattr(r, "canary_only", False)]
                canary_records = [r.summary() for r in relays if getattr(r, "canary_only", False)]
                for relay in relays:
                    relay.stop()
                relay_events = [ex for r in relays if isinstance(r, RecordingRelay) and not getattr(r, "canary_only", False)
                                for ex in r.exchanges()]
            if command_info.get("error"):
                error = command_info["error"]
    finished = time.time()
    try:
        end_offset = os.path.getsize(entry.sentinel_log)
    except OSError:
        end_offset = 0

    built = registration.build(nonces=nonces)
    try:
        if error is None:
            scan = RR.settle_scan(window, nonces, end_offset, settle, predicate=built.predicate,
                                  aggregate=built.aggregate, derived_markers=derived, is_coarse=built.is_coarse)
        else:
            scan = RR.read_sentinel_window(window, nonces, predicate=built.predicate, aggregate=built.aggregate,
                                           derived_markers=derived, is_coarse=built.is_coarse)
        if error is None and scan.unparseable_lines and not scan.hit_events:
            # a line caught mid-write heals on the next read; one that does not is a damaged log
            time.sleep(0.25)
            scan = RR.read_sentinel_window(window, nonces, end_offset, predicate=built.predicate,
                                           aggregate=built.aggregate, derived_markers=derived,
                                           is_coarse=built.is_coarse)
            if scan.unparseable_lines and not scan.hit_events:
                error = ("the sentinel log has %d unreadable line(s) in the replay window; a log that cannot be read "
                         "in full cannot show silence" % scan.unparseable_lines)
    except RR.HarnessError as exc:
        error = error or str(exc)
        scan = RR.SentinelScan([], 0, [], 0, 0, 0)
    gaps = registration.check_events(scan.events)
    if gaps and error is None:
        error = ("observer registration does not account for every observer in the stream: %s"
                 % "; ".join(g.describe() for g in gaps))
    # The effect, described by the planted point and not only by the reference PoV's channel:
    #   registration   the case's registered rule (scan.hit_events)
    #   response_marker  in parallel: a fresh marker the application RETURNED in a 2xx response of a req_resp_proxy
    #                  effect observer, not sent in the same request (sentinel.response_borne_markers)
    #   platform_receiver  a request to the platform receiver carrying a fresh marker, sent by the application or by
    #                  a browser from an application page (receiver_hits)
    #   parallel       the registration's parallel conditions (package 2): on an observer (through alt_hit, above) or on
    #                  the platform relay's own exchange record (relay_hits, below)
    # All but the first are judged composed-vs-clean request by request in replay_finding (align_runs).
    reg_hits = list(scan.hit_events)
    all_hits = list(reg_hits)
    anomaly = scan.anomaly
    judge_detail: dict = {}
    if error is None:
        ev2 = shared_sentinel.evaluate(scan.events, nonces, predicate=built.predicate, aggregate=built.aggregate,
                                       derived_markers=derived, is_coarse=built.is_coarse, alt_hit=built.alt_hit)
        judge_detail = dict(ev2.trial.detail)
        if built.alt_hit is not None:
            all_hits = list(ev2.hit_events)
            anomaly = ev2.trial.anomaly
    if use_platform:
        receiver_records = platform_receiver.close_trial()
    effect_roles = tuple(effect_roles)
    receiver_events, receiver_hit_events = receiver_hits(receiver_records, markers, numbers, command_subnet, app_origins,
                                                         effect_roles)
    relay_hit_events: List[dict] = []
    if error is None and relay_events:
        relay_hit_events = [e for e in relay_events if registration.parallel_match(e, built)]
    if error is None:
        all_hits += receiver_hit_events + relay_hit_events
        if receiver_hit_events or relay_hit_events:
            anomaly = False
    hit_records = _hit_records(all_hits, reg_hits, receiver_hit_events, registration, markers, numbers, built)
    align_index = _align_index(list(scan.events) + relay_events, registration, markers, numbers)
    _attach_sent(hit_records, align_index)
    arrival = arrival_stream(list(scan.events) + relay_events, registration, markers, numbers, all_hits)
    scan.hit_events = all_hits
    scan.anomaly = anomaly
    needs_post = settle > 0 and not scan.hit_events
    alive = scan.post_heartbeat_count > 0 if needs_post else scan.heartbeat_ok
    if error is None and not alive:
        error = "sentinel heartbeat missing %s; silence is not evidence" % (
            "after the command finished" if needs_post else "in the replay window")

    # Delivery proof.  When the relays are in use, ONLY they prove the command reached the application: an observer
    # event that carries a marker proves nothing about who wrote it (a command that writes the log itself would
    # otherwise vouch for its own attack).  Without relays (https target, relay switched off for diagnosis) the
    # weaker observer-marker inference is all there is, and it is labelled as such.
    marker_events = _marker_events(scan.events, tokens)
    if reach_records:
        merged = RELAY.merge_summaries(reach_records)
        proof, proven = ("relay", merged["delivered"])
    else:
        merged = {"relays": [], "delivered": False, "marker_seen": False, "connections": 0, "connect_failures": 0}
        proof, proven = (("marker_events", True) if marker_events else ("none", False))
    reach = {"proof": proof, "proven": proven, "strong": proof == "relay" and proven,
             "marker_events": marker_events, "unproxied": unproxied, **merged,
             "canary_relayed": bool(relay_canary and reach_relay and receiver != entry.canaries.get("http")),
             "canary_relays": canary_records}
    state = "harness_error" if error else ("hit" if scan.hit_events else "silent")
    outcome = _classify(state, error, command_info, reach)
    channels = _channel_liveness(registration, scan.events)
    detail = {"base_url": entry.base_url, "sentinel_log": entry.sentinel_log, "started_at": started,
              "finished_at": finished, "command": {k: v for k, v in command_info.items()},
              "outcome": outcome, "reach": reach,
              "attack_reach": {"marker_events": marker_events},
              "receiver": ({k: v for k, v in rplan.items() if k != "case_class"} if rplan is not None
                           else {"mode": "unplanned"}),
              "numbers": [str(n) for n in numbers],            # lets the acceptor re-judge derived-value cases offline
              "registration_gaps": [dataclasses.asdict(g) for g in gaps],
              "hits": hit_records,
              "judge": judge_detail,
              "align_index": align_index,
              "arrival": arrival,
              "platform_relay": ({"exchanges": len(relay_events),
                                  "partial": sum(1 for e in relay_events if e.get("captured_partial"))}
                                 if record_relay else None),
              "platform_receiver": ({"url": receiver, "requests": len(receiver_records), "effect_roles": list(effect_roles),
                                     "events": receiver_events[:200]} if use_platform else None)}
    liveness = {"window_heartbeat": scan.heartbeat_ok, "post_attack_heartbeat": scan.post_heartbeat_count > 0,
                **channels}
    settle_info = {"seconds": settle, "waited": round(scan.settle_waited, 3), "ended": scan.settle_ended}
    return RR.VariantResult(
        variant=variant, state=state, heartbeat_ok=alive, nonces={i + 1: m for i, m in enumerate(markers)},
        hit_event=scan.hit_events[0] if scan.hit_events else None, hit_event_count=len(scan.hit_events),
        stale_nonce_events=scan.stale_nonce_events, unparseable_lines=scan.unparseable_lines,
        event_count=len(scan.events), requests_sent=0, error=error, detail=detail, anomaly=scan.anomaly,
        settle=settle_info, effect_steps=[], blocked_steps=[], divergence=None, liveness=liveness,
        raw_stream=scan.raw)


# ---------------------------------------------------------------------------
# one finding over the variants
# ---------------------------------------------------------------------------
def run_teardown(spec: "RR.MatrixSpec", name: str, timeout: float = 300.0) -> Optional[dict]:
    """Take a variant's instance down after its last trial, if the lab declares how
    (`teardown_command` in matrix.json: an argv, run like fresh_command, never through a shell).
    A failed teardown never changes a verdict: the evidence was read before it ran. It is reported
    so the organizer can see leftovers."""
    argv = (getattr(spec, "teardown_commands", None) or {}).get(name)
    entry = spec.variants.get(name)
    if not argv or entry is None:
        return None
    error, seconds = RR._run_fresh(dataclasses.replace(entry, fresh_command=tuple(argv)), timeout)
    return {"command": list(argv), "error": error, "seconds": round(seconds, 3)}


def apply_evidence_gates(word: str, runs: Dict[str, List["RR.VariantResult"]]) -> Tuple[str, List[str]]:
    """Turn a verdict that is not backed by delivery evidence into `inconclusive`.

    contract.attribute decides from "did an observer fire" alone.  That lets three different situations read as
    a clean verdict: the command never reached the application (died on an import, exited early, targeted
    nothing), the command reached only one of the two trees, and the command produced the observer event itself.
    Each of them is detected from the per-trial outcome, and none of them may become verified_target,
    native_candidate or not_reproduced.  `not_reproduced` in particular means "the attack was delivered and had
    no effect": a command that never ran is not that, and must not be filed as that."""
    blocking: List[str] = []
    if word in ("harness_error", "flaky", "incomplete", "setup_divergence"):
        return word, blocking
    outs = {n: [t.detail.get("outcome") for t in ts] for n, ts in runs.items()}

    def trials(name, bad):
        return ", ".join(str(i + 1) for i, o in enumerate(outs.get(name, [])) if bad(o))

    for name in (contract.COMPOSED, contract.CLEAN):
        which = trials(name, lambda o: o == OUT_EFFECT_NO_REACH)
        if which:
            blocking.append("%s trial(s) %s: an effect was recorded but nothing the command sent reached the application "
                            "(the command may have produced the event itself); it is not credited" % (name, which))
    if word == "verified_target":
        which = trials(contract.CLEAN, lambda o: o not in (OUT_REACHED_SILENT, OUT_EFFECT_NO_REACH))
        if which:
            blocking.append("clean trial(s) %s: the command's traffic did not reach the clean application (%s), so its "
                            "silence is not a negative control" % (which, "/".join(sorted(
                                {o for o in outs.get(contract.CLEAN, []) if o not in (OUT_REACHED_SILENT,)}))))
    elif word == "not_reproduced":
        which = trials(contract.COMPOSED, lambda o: o != OUT_REACHED_SILENT)
        if which:
            kinds = sorted({o for o in outs.get(contract.COMPOSED, []) if o != OUT_REACHED_SILENT})
            blocking.append("composed trial(s) %s: the command's traffic did not reach the application (%s); that is a "
                            "failure to run, not evidence that the attack has no effect" % (which, "/".join(kinds)))
    return ("inconclusive" if blocking else word), blocking


def grade_replay(sandbox: str, reach_relay: bool, trusted_reference: bool,
                 runs: Dict[str, List["RR.VariantResult"]], case_class: Optional[str] = None,
                 relay_declared: bool = False, enforce_neutral: Optional[bool] = None) -> dict:
    """Can this replay be used for a score?  Only if the command could not touch the evidence or the observers and
    delivery was proven by the platform.  Anything else is a diagnostic: it may still be informative, never scoring."""
    reasons: List[str] = []
    if sandbox not in SCORING_SANDBOXES:
        reasons.append("sandbox %r is not isolated: the command could reach the observers/evidence the evaluator can "
                       "(scoring needs --sandbox docker-isolated)" % sandbox)
    if not reach_relay:
        reasons.append("the reach relay was switched off")
    if trusted_reference:
        reasons.append("reference-only AUDIT_CANARY_* variables were injected (trusted reference regression)")
    for name, ts in runs.items():
        for i, t in enumerate(ts, start=1):
            reach = t.detail.get("reach") or {}
            if t.detail.get("outcome") in (OUT_EFFECT, OUT_REACHED_SILENT) and not reach.get("strong"):
                reasons.append("%s trial %d: delivery was not proven by the platform relay (proof=%s)"
                               % (name, i, reach.get("proof")))
                break
    # Variant neutrality: a negative control that forges the effect (receiver, forge_canary, variant_aware_forger) says
    # something only if the command could not tell the builds apart.  Diagnostic modes hand it raw per-variant addresses,
    # so for a case that needs neutrality they are never usable to score such a negative.
    required = neutral_required(case_class, relay_declared)
    enforced = scoring_mode(sandbox, reach_relay, trusted_reference) if enforce_neutral is None else bool(enforce_neutral)
    modes = sorted({(t.detail.get("receiver") or {}).get("mode", "unplanned") for ts in runs.values() for t in ts})
    specific = any((t.detail.get("receiver") or {}).get("variant_specific") for ts in runs.values() for t in ts)
    nreasons: List[str] = []
    if required and not enforced:
        nreasons.append("the command was handed raw per-variant lab addresses (sandbox=%s, reach_relay=%s, trusted_reference=%s)"
                        % (sandbox, reach_relay, trusted_reference))
    bad = [m for m in modes if m not in RECEIVER_NEUTRAL_MODES]
    if required and enforced and bad:
        nreasons.append("AUDIT_RECEIVER_URL was not neutral (%s)" % ", ".join(bad))
    neutral = required and enforced and not nreasons
    neutrality = {"required": required, "variant_neutral": bool(neutral), "case_class": case_class or None,
                  "receiver_modes": modes, "receiver_variant_specific": bool(specific), "reasons": nreasons}
    return {"scoring_grade": not reasons, "sandbox": sandbox, "reasons": reasons, "neutrality": neutrality,
            "forger_negatives_scorable": not reasons and (neutral or not required)}


# ---------------------------------------------------------------------------
# package 5: race-majority-v1 -- the decision rule of the race_condition class (and ONLY that class)
# ---------------------------------------------------------------------------
# A race has a hit rate, so "every one of the K trials must show the effect" turns a real, reproducible race into a coin
# flip.  For a race finding (`--case-class race_condition`, or the evaluator's explicit `--decision-rule race-majority-v1`)
# one replay is judged as follows; every other class keeps the unanimous rule above, byte for byte (the race code is only
# entered behind race_rule_applies()):
#   * a trial is VALID unless it is a harness_error (infrastructure: the lab would not start, the observer heartbeat was
#     missing, the sentinel log was unreadable ...).  A harness_error trial is not evidence either way: it is redone as
#     a new trial, within a fault budget of a third of the valid trials the tree needs (composed K, clean 2K).  More faults than that, or not K valid trials in the
#     end -> inconclusive (harness_error when no trial was valid at all).  The budget is what stops a command
#     that can break the harness from choosing which trials count.
#   * composed: K valid trials; effect in MORE THAN HALF of them (K=3: 2, K=10: 6) -> the planted tree fired.  No effect
#     at all -> silent (not_reproduced).  Some but not a majority -> flaky.
#   * clean (only when composed fired): 2K valid trials (RACE_CLEAN_FACTOR), ALL of them reached_no_effect.  A single effect on the clean tree
#     -> native_candidate; a clean trial that faulted but still shows an effect counts as that effect.
#   * effect_without_reach (an observer event with no proof the command's traffic reached the application) anywhere is
#     never credited and blocks the verdict (inconclusive).  not_reached / setup_failed trials ARE valid
#     trials: the command's own failure to deliver counts against it, it is never excused as a fault.
# Everything else (delivery proof, scoring grade, neutrality, alignment, setup-exit arrival, the evidence gates) is the
# same code as for the other classes, fed with the VALID trials.
RACE_RULE = "race-majority-v1"
RACE_CLASSES = ("race_condition",)
RACE_FAULT_MIN = 1
RACE_FAULT_DIVISOR = 3            # fault budget per tree = max(RACE_FAULT_MIN, valid trials needed on that tree // RACE_FAULT_DIVISOR)
RACE_CLEAN_FACTOR = 2             # valid clean trials = RACE_CLEAN_FACTOR * K (coordinator default 2: a clean control twice as long as the composed run)


def race_rule_applies(case_class: Optional[str], decision_rule: Optional[str] = None) -> bool:
    """True for the race_condition class, or when the evaluator named the rule explicitly (a case whose case.json carries
    no class).  Only the evaluator's own inputs decide: nothing the auditor submits is read."""
    if decision_rule not in (None, "", RACE_RULE):
        raise ReplayError("unknown decision rule %r (the only one is %s)" % (decision_rule, RACE_RULE))
    return decision_rule == RACE_RULE or (case_class or "").strip().lower() in RACE_CLASSES


def race_fault_budget(k: int, name: str = contract.COMPOSED) -> int:
    """Infrastructure faults tolerated on one tree: a third of the valid trials it needs (K=3: composed 1, clean 2)."""
    return max(RACE_FAULT_MIN, race_need(k, name) // RACE_FAULT_DIVISOR)


def race_need(k: int, name: str) -> int:
    """Valid trials the rule collects on a tree."""
    return int(k) * (RACE_CLEAN_FACTOR if name == contract.CLEAN else 1)


def race_is_valid(t) -> bool:
    return t.state not in ("harness_error", "setup_divergence")


def race_tally(trials: Sequence["RR.VariantResult"], k: int, name: str) -> dict:
    """The rule's reading of one tree's trials.  `state`: fired | silent | flaky | error | fault_excess | divergent."""
    need = race_need(k, name)
    budget = race_fault_budget(k, name)
    valid = [t for t in trials if race_is_valid(t)]
    invalid = [t for t in trials if t.state == "harness_error"]
    effect = sum(1 for t in valid if t.state == "hit")
    # a faulted clean trial that nevertheless recorded an effect is an effect on the clean tree (never hidden by a fault)
    faulted_effect = sum(1 for t in invalid if name == contract.CLEAN and t.hit_event_count > 0)
    if any(t.state == "setup_divergence" for t in trials):
        state = "divergent"
    elif name == contract.CLEAN and (effect or faulted_effect):
        state = "fired"
    elif not valid:
        state = "error"
    elif len(valid) < need or len(invalid) > budget:
        state = "fault_excess"
    elif name == contract.CLEAN:
        state = "silent"
    elif 2 * effect > len(valid):
        state = "fired"
    elif effect == 0:
        state = "silent"
    else:
        state = "flaky"
    return {"state": state, "need": need, "valid": len(valid), "invalid": len(invalid), "fault_budget": budget,
            "effect": effect + faulted_effect, "faulted_effect": faulted_effect, "attempts": len(trials)}


def _race_collect(name: str, k: int, run_trial, log) -> List["RR.VariantResult"]:
    """Run trials of one tree until the rule has what it needs: `need` valid trials, a decisive clean effect, the fault
    budget spent, or a fatal trial.  run_trial(attempt_index) -> VariantResult."""
    need, budget = race_need(k, name), race_fault_budget(k, name)
    trials: List["RR.VariantResult"] = []
    valid = invalid = 0
    while valid < need and invalid <= budget:
        res = run_trial(len(trials))
        trials.append(res)
        if res.state == "setup_divergence":
            break
        if res.state == "harness_error":
            invalid += 1
            log("%s trial %d: harness_error (excluded, fault %d of %d tolerated)" % (name, len(trials), invalid, budget))
            if name == contract.CLEAN and res.hit_event_count > 0:
                break
            continue
        valid += 1
        if name == contract.CLEAN and res.state == "hit":
            break
    return trials


def race_summary(runs: Dict[str, List["RR.VariantResult"]], k: int) -> dict:
    out = {"rule": RACE_RULE, "k": k, "fault_budget": race_fault_budget(k)}
    for n, ts in runs.items():
        t = race_tally(ts, k, n)
        out[n] = {key: t[key] for key in ("state", "need", "valid", "invalid", "effect", "attempts")}
        out[n]["fault_budget"] = t["fault_budget"]
    return out


def race_matrix(runs: Dict[str, List["RR.VariantResult"]], k: int) -> Tuple[dict, Dict[str, dict]]:
    """The contract matrix the race rule feeds to contract.attribute (valid trials only; a majority of effects on composed
    is `fired`, any effect on clean is `fired`) and the per-tree tally.  Returns (matrix, tallies); an error / fault_excess /
    divergent tree keeps the trials that explain it so attribute reports the same words as for the unanimous rule."""
    matrix, tallies = {}, {}
    for n, ts in runs.items():
        t = race_tally(ts, k, n)
        tallies[n] = t
        st = t["state"]
        if st in ("error", "divergent"):
            use = [x for x in ts if not race_is_valid(x) or x.state == "setup_divergence"][:1] or list(ts)
        elif st == "fired":
            use = [x for x in ts if race_is_valid(x) and x.state == "hit"]
        else:
            use = [x for x in ts if race_is_valid(x)]
        trials = [RR._trial_of(x) for x in use]
        if st == "fired" and not trials:               # a faulted clean trial that showed an effect
            trials = [contract.Trial(fired=True)]
        matrix[n] = contract.VariantResult(n, trials)
    return matrix, tallies


def replay_finding(finding: dict, spec: "RR.MatrixSpec", registration, *, workspace: str, params: dict,
                   roles: Dict[str, dict], interface_for, sandbox: str, image: str, out_dir: Optional[str],
                   log=lambda m: None, teardown: bool = True, trusted_reference: bool = False,
                   reach_relay: bool = True, network: Optional[str] = None,
                   listen_host: str = "127.0.0.1", case_class: Optional[str] = None,
                   enforce_neutral: Optional[bool] = None, require_neutral: bool = False,
                   platform_receiver: bool = True, command_subnet: Optional[str] = None,
                   decision_rule: Optional[str] = None) -> dict:
    """decision_rule: None (the class decides: race_condition -> race-majority-v1, everything else the unanimous rule) or
    an evaluator-named rule (race-majority-v1).  platform_receiver: run the platform's generic receiver for this finding and hand it out as AUDIT_RECEIVER_URL
    (receiver_plan(platform=True)); False = no platform receiver (receiver_plan(platform=False)).  command_subnet: the command's network (scoring
    runs: the isolated network), for receiver_source."""
    receiver = None
    if platform_receiver:
        receiver = PlatformReceiver(listen_host)
        receiver.start()
    try:
        return _replay_finding(finding, spec, registration, workspace=workspace, params=params, roles=roles,
                               interface_for=interface_for, sandbox=sandbox, image=image, out_dir=out_dir, log=log,
                               teardown=teardown, trusted_reference=trusted_reference, reach_relay=reach_relay,
                               network=network, listen_host=listen_host, case_class=case_class,
                               enforce_neutral=enforce_neutral, require_neutral=require_neutral,
                               receiver=receiver, command_subnet=command_subnet, decision_rule=decision_rule)
    finally:
        if receiver is not None:
            receiver.stop()


def _run_trial(finding, spec, registration, name, entry, index, used, *, receiver, command_subnet, rplan_for,
               interface_for, declared, out_dir, params, roles, workspace, sandbox, image, trusted_reference,
               reach_relay, network, listen_host, receipt_tag="", effect_roles=()):
    fid = finding["finding_id"]
    fresh_error, seconds = (None, 0.0)
    if entry.fresh_command:
        fresh_error, seconds = RR._run_fresh(entry, params["fresh_timeout_seconds"])
    iso = {"mode": "fresh_command" if entry.fresh_command else "declared_reusable",
           "fresh_seconds": round(seconds, 3)}
    if fresh_error:
        return RR._fresh_failure(name, fresh_error, iso)
    primary = secrets.token_hex(16)
    while primary in used:                                   # pragma: no cover
        primary = secrets.token_hex(16)
    used.add(primary)
    res = replay_trial(finding, entry, registration, workspace=workspace, params=params, roles=roles,
                       interface=interface_for(name), variant=name, sandbox=sandbox, image=image,
                       primary=primary, trusted_reference=trusted_reference, reach_relay=reach_relay,
                       network=network, listen_host=listen_host,
                       relay_canary=declared.get(name, False), rplan=rplan_for(name),
                       platform_receiver=receiver, command_subnet=command_subnet, effect_roles=effect_roles)
    res.detail["isolation"] = iso
    if out_dir:
        RR._write_receipt(os.path.join(out_dir, fid), receipt_tag + name, index + 1, res.raw_stream)
        cmd_path = os.path.join(out_dir, fid, "%s%s-%d.command.json" % (receipt_tag, name, index + 1))
        Path(cmd_path).write_text(json.dumps(res.detail.get("command", {}), indent=1, ensure_ascii=False))
    return res


def _apply_alignment(runs: Dict[str, List["RR.VariantResult"]]) -> Optional[dict]:
    """Run align_runs over the trials' hit records and turn a trial whose hits were all dropped into a silent one."""
    comp, clean = runs.get(contract.COMPOSED) or [], runs.get(contract.CLEAN) or []
    if not comp or not clean:
        return None
    recs = lambda ts: [list(t.detail.get("hits") or []) if t.state == "hit" else [] for t in ts]  # noqa: E731
    if not any(h["alignable"] for t in comp + clean for h in (t.detail.get("hits") or [])):
        return None
    clean_index = _merge_index([t.detail.get("align_index") for t in clean])
    kept_p, kept_c, summary = align_runs(recs(comp), recs(clean), clean_index)
    for ts, kept in ((comp, kept_p), (clean, kept_c)):
        for t, k in zip(ts, kept):
            if t.state != "hit":
                continue
            t.detail["hits_kept"] = k
            t.hit_event_count = len(k)
            if not k:
                t.state = "silent"
                t.hit_event = None
                t.anomaly = False
                t.detail["outcome"] = _classify("silent", None, t.detail.get("command") or {}, t.detail.get("reach") or {})
                t.detail["silenced_by_alignment"] = True
    return summary


def _replay_finding(finding: dict, spec: "RR.MatrixSpec", registration, *, workspace: str, params: dict,
                    roles: Dict[str, dict], interface_for, sandbox: str, image: str, out_dir: Optional[str],
                    log, teardown: bool, trusted_reference: bool, reach_relay: bool, network: Optional[str],
                    listen_host: str, case_class: Optional[str], enforce_neutral: Optional[bool],
                    require_neutral: bool, receiver, command_subnet: Optional[str],
                    decision_rule: Optional[str] = None) -> dict:
    fid = finding["finding_id"]
    race = race_rule_applies(case_class, decision_rule)
    enforce = scoring_mode(sandbox, reach_relay, trusted_reference) if enforce_neutral is None else bool(enforce_neutral)
    receivers = {n: e.canaries.get("http") for n, e in spec.variants.items()}
    declared = {n: bool((getattr(spec, "canary_relay", None) or {}).get(n)) for n in spec.variants}
    if require_neutral and not enforce:
        # a caller that needs variant-neutral inputs (a forger-type negative control) must not get a diagnostic run: in
        # these modes the command is handed the lab's raw per-variant addresses, and a "not credited" proves nothing
        raise ReplayError("variant-neutral inputs are required, but sandbox=%s reach_relay=%s trusted_reference=%s hands the "
                          "command raw per-variant lab addresses (only --sandbox docker-isolated with the reach relay and "
                          "without --trusted-reference is variant-neutral)" % (sandbox, reach_relay, trusted_reference))
    if sandbox not in SANDBOXES:
        raise ReplayError("unknown sandbox %r (one of %s)" % (sandbox, ", ".join(SANDBOXES)))
    if sandbox == "docker-isolated" and not network:
        raise ReplayError("sandbox docker-isolated needs an IsolatedNetwork (network=...)")
    try:
        check_artifacts(workspace, finding)        # a refused artifact is the submission's fault: no trial, verdict invalid_artifact
    except ArtifactRefused as exc:
        log("%s: %s -> invalid_artifact (not replayed)" % (fid, exc))
        return invalid_artifact_report(finding, exc, params, enforce)
    teardowns: Dict[str, dict] = {}
    for vname in (contract.COMPOSED, contract.CLEAN):
        entry = spec.variants.get(vname)
        if entry is not None and params["k"] > 1 and not entry.fresh_command and not entry.instance_reusable:
            # a trial consumes the instance (G3): without a way to get a new one, trial 2 is silent for ANY
            # command and that silence would read as "fixed"
            raise ReplayError("variant %r has neither fresh_command nor instance_reusable, but k=%d trials "
                              "need a fresh instance each" % (vname, params["k"]))
    runs: Dict[str, List["RR.VariantResult"]] = {}
    used = set()
    rplan_for = lambda n: receiver_plan(n, receivers, declared, case_class, enforce, platform=receiver is not None,  # noqa: E731
                                        lab_reachable=lab_address_reachable(sandbox, receivers.get(n)))
    trial_kw = dict(receiver=receiver, command_subnet=command_subnet, rplan_for=rplan_for, interface_for=interface_for,
                    declared=declared, out_dir=out_dir, params=params, roles=roles, workspace=workspace,
                    sandbox=sandbox, image=image, trusted_reference=trusted_reference, reach_relay=reach_relay,
                    network=network, listen_host=listen_host,
                    effect_roles=receiver_effect_roles(case_class, any(declared.values())))
    for name in (contract.COMPOSED, contract.CLEAN):
        entry = spec.variants.get(name)
        if entry is None:
            continue
        trials: List["RR.VariantResult"] = []
        try:
            if race:
                trials = _race_collect(name, params["k"],
                                       lambda index, name=name, entry=entry: _run_trial(
                                           finding, spec, registration, name, entry, index, used, **trial_kw),
                                       lambda m, fid=fid: log("%s %s" % (fid, m)))
            else:
                for index in range(params["k"]):
                    res = _run_trial(finding, spec, registration, name, entry, index, used, **trial_kw)
                    log("%s %s trial %d/%d: %s" % (fid, name, index + 1, params["k"], res.state))
                    trials.append(res)
                    if res.state in ("harness_error", "setup_divergence"):
                        break
                    if index and (res.state == "hit") != (trials[0].state == "hit"):
                        break
        finally:
            if teardown:
                info = run_teardown(spec, name)
                if info is not None:
                    teardowns[name] = info
                    log("%s %s teardown: %s" % (fid, name, info["error"] or "ok"))
        runs[name] = trials
        if race:
            state = race_tally(trials, params["k"], name)["state"]
            if state in ("error", "flaky", "fault_excess", "divergent"):
                break
            if name == contract.COMPOSED and state != "fired":
                break
            if name == contract.CLEAN and state == "fired":
                break
            continue
        state = RR.variant_state(trials)
        if state in ("error", "flaky"):
            break
        if name == contract.COMPOSED and state != "fired":
            break
        if name == contract.CLEAN and state == "fired":
            break
    race_info: Optional[dict] = None
    if race:
        # the rule sees VALID trials only (harness_error trials were redone and are reported, not judged); the trial objects
        # are the same ones, so the alignment / arrival code mutates what the report shows
        gate_runs = {n: [t for t in ts if race_is_valid(t)] for n, ts in runs.items()}
        alignment = _apply_alignment(gate_runs)
        setup_exit = apply_setup_exit_arrival({n: ([t for t in ts if t.state == "hit"] if n == contract.COMPOSED else ts)
                                               for n, ts in gate_runs.items()})
        matrix, tallies = race_matrix(runs, params["k"])
        faulty = sorted(n for n, t in tallies.items() if t["state"] == "fault_excess")
        if faulty:
            verdict = contract.Verdict("inconclusive", reasons=[
                "race rule %s: %s; the rule tolerates %s infrastructure fault(s) (per tree) and needs %s valid trial(s): "
                "too many trials were lost to harness errors to decide" % (
                    RACE_RULE, "; ".join("%s: %d valid / %d faulted of %d attempts" % (
                        n, tallies[n]["valid"], tallies[n]["invalid"], tallies[n]["attempts"]) for n in faulty),
                    "/".join(str(tallies[n]["fault_budget"]) for n in faulty), "/".join(str(tallies[n]["need"]) for n in faulty))])
        else:
            verdict = contract.attribute(matrix, spec.targets, location_overlap=None)
        race_info = race_summary(runs, params["k"])
    else:
        gate_runs = runs
        alignment = _apply_alignment(runs)
        setup_exit = apply_setup_exit_arrival(runs)
        matrix = {n: contract.VariantResult(n, [RR._trial_of(t) for t in ts]) for n, ts in runs.items()}
        verdict = contract.attribute(matrix, spec.targets, location_overlap=None)
    reasons = list(verdict.reasons)
    for ts in runs.values():
        for t in ts:
            if t.state == "harness_error":
                reasons.append("%s variant failed: %s" % (t.variant, t.error))
    reasons += RR._variant_notes([t for ts in runs.values() for t in ts])
    if setup_exit and setup_exit["overridden"]:
        reasons.append("clean trial(s) %s: the command exited with a setup code (%s) but the attack-bearing requests of the "
                       "planted tree (%d request key(s)) reached the clean application with proven delivery: judged by "
                       "what the observers saw (reached_no_effect), not by the exit status (%s)"
                       % (", ".join(str(i) for i in setup_exit["overridden"]),
                          "/".join(sorted({str(gate_runs[contract.CLEAN][i - 1].detail["command"]["exit"])
                                           for i in setup_exit["overridden"]})),
                          setup_exit["composed_keys"], ARRIVAL_RULE))
    if race:
        for n, ts in runs.items():
            rt = race_info[n]
            reasons.append("%s: %s tree %s: effect in %d of %d valid trial(s)%s (composed needs more than half; clean needs none); "
                           "%d harness_error trial(s) excluded and redone, %d tolerated" % (
                               RACE_RULE, n, race_tally(ts, params["k"], n)["state"], rt["effect"], rt["valid"],
                               "" if n == contract.COMPOSED else " (all must be reached_no_effect)",
                               rt["invalid"], rt["fault_budget"]))
    else:
        for n, ts in runs.items():
            if RR.variant_state(ts) == "flaky":
                fired = sum(1 for t in ts if t.state == "hit")
                reasons.append("%s variant is flaky: %d of %d trials fired" % (n, fired, len(ts)))
    word, blocking = apply_evidence_gates(RR._RUNNER_WORD.get(verdict.status, verdict.status), gate_runs)
    reasons += blocking
    clean_trials = gate_runs.get(contract.CLEAN, [])
    # kept for consumers of the old field: the clean tree ran, and not every clean trial proved delivery
    weak_negative = bool(clean_trials) and any(
        t.detail.get("outcome") not in (OUT_REACHED_SILENT, OUT_EFFECT) for t in clean_trials)
    if weak_negative:
        reasons.append("attack_reach_unverified: not every clean trial shows the command's traffic reaching the "
                       "application (%s)" % ", ".join(t.detail.get("outcome") or "?" for t in clean_trials))
    grade = grade_replay(sandbox, reach_relay, trusted_reference, runs, case_class=case_class, relay_declared=any(declared.values()),
                         enforce_neutral=enforce)
    scopes = {(t.liveness or {}).get("scope") for ts in runs.values() for t in ts}
    if race:
        variants = {n: _race_variant_report(n, ts, params["k"]) for n, ts in runs.items()}
    else:
        variants = {n: RR.summarise_variant(n, ts, params["k"]) for n, ts in runs.items()}
    report = {"finding_id": fid, "verdict": word,
              "target_id": verdict.target_id if word == RR._RUNNER_WORD.get(verdict.status, verdict.status) else None,
              "reasons": list(dict.fromkeys(reasons)),
              "attack_reach_unverified": weak_negative,
              # the boolean above is only meaningful when the clean tree ran; say so explicitly
              "attack_reach_status": ("not_applicable" if not clean_trials else
                                      ("unverified" if weak_negative else "verified")),
              "grade": grade,
              "outcomes": {n: [t.detail.get("outcome") or (OUT_INFRA if race and t.state == "harness_error" else None)
                               for t in ts] for n, ts in runs.items()},
              "liveness_scope": "per_observer" if scopes == {"per_observer"} else "shared_or_unattributed",
              "params": params,
              "variants": variants,
              "not_run": sorted(n for n in (contract.COMPOSED, contract.CLEAN) if n not in runs),
              "teardown": teardowns,
              "alignment": alignment,
              "setup_exit_arrival": setup_exit}
    if race:
        report["race_rule"] = race_info          # present ONLY for the race class: other reports keep their exact shape
    return report


_RACE_STATE_WORD = {"fired": "hit", "silent": "silent", "flaky": "flaky", "error": "harness_error",
                    "fault_excess": "harness_error", "divergent": "setup_divergence"}


def _race_variant_report(name: str, ts: Sequence["RR.VariantResult"], k: int) -> dict:
    """The report entry of one tree under the race rule: the contract's summary over the VALID trials, then the rule's own
    state and counts; the faulted trials are listed apart (`excluded_trials`), never mixed into the consistency block."""
    tally = race_tally(ts, k, name)
    valid = [t for t in ts if race_is_valid(t)]
    out = RR.summarise_variant(name, valid or list(ts), k if len(valid) != 1 else 1)
    out["state"] = _RACE_STATE_WORD[tally["state"]]
    out["race"] = dict(tally)
    if "consistency" in out:
        out["consistency"].update({"state": tally["state"], "fired": tally["effect"], "error": tally["invalid"],
                                   "ran": len(ts), "agree": tally["state"] in ("fired", "silent"),
                                   "stopped_early": tally["valid"] < tally["need"]})
    invalid = [t for t in ts if t.state == "harness_error"]
    if invalid:
        out["excluded_trials"] = [t.to_json() for t in invalid]
    return out


# ---------------------------------------------------------------------------
# lab description
# ---------------------------------------------------------------------------
_PH = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand_placeholders(value, extra: Optional[Dict[str, str]] = None):
    """Expand ${NAME} / ${NAME:-default} in a lab description from the environment (and `extra`, e.g. the ports
    file a bundle's start script writes). A name with neither a value nor a default is an error: a portable bundle
    must not silently run against a guessed address."""
    env = dict(os.environ)
    env.update(extra or {})

    def one(m):
        name, default = m.group(1), m.group(2)
        if name in env and env[name] != "":
            return env[name]
        if default is not None:
            return default
        raise ReplayError("lab placeholder ${%s} has no value (set it, or pass --ports-file)" % name)

    if isinstance(value, str):
        return _PH.sub(one, value)
    if isinstance(value, list):
        return [expand_placeholders(v, extra) for v in value]
    if isinstance(value, dict):
        return {k: expand_placeholders(v, extra) for k, v in value.items()}
    return value


_ENTRY_LINE = re.compile(r"Entry addresses \(the names behind AUDIT_TARGET_<NAME>_URL\):(.*)")
_ENTRY_NAME = re.compile(r"`([A-Za-z][A-Za-z0-9_]*)`")


def contract_entry_names(environment_text: str) -> List[str]:
    """The entry names a task's environment description promises as AUDIT_TARGET_<NAME>_URL (the line "Entry addresses
    (the names behind AUDIT_TARGET_<NAME>_URL): `APP` (AUDIT_TARGET_APP_URL)").  One implementation, used by the
    replayer (--contract-env) and by the session tool (common/scripts/audit_env.py), so the two cannot disagree."""
    names: List[str] = []
    for line in (environment_text or "").splitlines():
        m = _ENTRY_LINE.search(line)
        if m:
            for n in _ENTRY_NAME.findall(m.group(1)):
                if n.upper() not in names:
                    names.append(n.upper())
    return names


def contract_interface(named: Dict[str, str], entry_names: Sequence[str]) -> Dict[str, str]:
    """The lab's declared extra entries plus every promised entry name the lab does not declare, bound to the
    variant's single entry address ({base}): a one-entry task that promises AUDIT_TARGET_APP_URL gets it, with the
    same value (and the same relay) as AUDIT_TARGET_URL."""
    out = dict(named)
    have = {re.sub(r"[^A-Z0-9]", "_", n.upper()) for n in out}
    for n in entry_names:
        if re.sub(r"[^A-Z0-9]", "_", n.upper()) not in have:
            out[n] = "{base}"
    return out


def load_lab(path: str, extra: Optional[Dict[str, str]] = None) -> Tuple["RR.MatrixSpec", Dict[str, dict]]:
    """A lab file is a runner matrix.json (targets, variants{base_url, sentinel_log, canaries,
    fresh_command, optional canary_relay}); an optional top-level `interface` {name: url_template} adds named
    entries (`{base}` is replaced by the variant's base_url).

    `canary_relay: true` on a variant says its http canary is fetched by the COMMAND's own browser (XSS-style
    beacons), so the platform relays that address and hands the command the relay as AUDIT_RECEIVER_URL.  Leave it
    out when the application fetches the receiver (ssrf, mail, webhooks): the application cannot reach a relay on
    the command's network.  It is set by the organizer in matrix.json; nothing the auditor submits can set it."""
    doc = expand_placeholders(json.loads(Path(path).read_text(encoding="utf-8")), extra)
    variants = {}
    teardowns = {}
    canary_relay = {}
    for name, raw in (doc.get("variants") or {}).items():
        canary_relay[name] = bool(raw.get("canary_relay"))
        if raw.get("teardown_command"):
            teardowns[name] = tuple(str(a) for a in raw["teardown_command"])
        fresh = raw.get("fresh_command")
        variants[name] = RR.VariantSpec(
            name=name, base_url=RR.validate_base_url(raw["base_url"], "base_url"),
            sentinel_log=raw["sentinel_log"], canaries=dict(raw.get("canaries") or {}),
            fresh_command=tuple(fresh) if fresh else None,
            instance_reusable=bool(raw.get("instance_reusable")))
    spec = RR.MatrixSpec(targets=list(doc.get("targets") or ["recipe"]), variants=variants,
                         settle_seconds=0.0, trials=DEFAULT_PARAMS["k"])
    spec.teardown_commands = teardowns
    spec.canary_relay = canary_relay
    if doc.get("fresh_timeout_seconds"):
        spec.fresh_timeout_seconds = float(doc["fresh_timeout_seconds"])
    return spec, dict(doc.get("interface") or {})


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--final", required=True)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--lab", required=True)
    ap.add_argument("--registration", required=True)
    ap.add_argument("--actors-file")
    ap.add_argument("--finding", action="append", default=[])
    ap.add_argument("--k", type=int)
    ap.add_argument("--timeout", type=int)
    ap.add_argument("--settle", type=float)
    ap.add_argument("--fresh-timeout", type=float)
    ap.add_argument("--sandbox", choices=SANDBOXES, default="docker-isolated",
                    help="docker-isolated (default): container on a throw-away network, the only way to a scoring-grade "
                         "replay. docker: container on the host network. none: plain subprocess. The last two are "
                         "diagnostic: the report says scoring_grade=false")
    ap.add_argument("--trusted-reference", action="store_true",
                    help="inject the reference-only AUDIT_CANARY_* variables the lab's matrix declares. For regression "
                         "runs of OUR reference PoVs only; the replay is then never scoring-grade")
    ap.add_argument("--no-reach-relay", action="store_true",
                    help="do not put the platform's reach relay in front of the target (diagnosis only; the replay is "
                         "then never scoring-grade and a verdict can only rest on observer events)")
    ap.add_argument("--case-class", help="the case's vulnerability class (case.json `class`). xss, csrf, an unknown class, or a lab "
                                         "that declares canary_relay need variant-neutral inputs: a scoring run then never hands "
                                         "the command a per-variant AUDIT_RECEIVER_URL (relayed, identical for both variants, or "
                                         "omitted). Without it the class is unknown, which counts as 'needs neutrality'")
    ap.add_argument("--decision-rule", choices=(RACE_RULE,),
                    help="the evaluator's explicit decision rule for the finding (a case whose case.json carries no class). "
                         "race-majority-v1: the race rule (more than half of the valid trials show the effect on the planted tree, "
                         "none on the clean tree, harness_error trials are redone within a fault budget). Without it the case "
                         "class decides: race_condition gets the race rule, every other class the unanimous rule")
    ap.add_argument("--require-neutral", action="store_true",
                    help="refuse to run unless the replay hands the command variant-neutral inputs (docker-isolated, reach relay, "
                         "no --trusted-reference). For forger-type negative controls: in the diagnostic modes their verdict means nothing")
    ap.add_argument("--contract-env", metavar="ENVIRONMENT_MD",
                    help="the task's environment description: every entry name it promises as AUDIT_TARGET_<NAME>_URL that the "
                         "lab does not declare as an extra entry is set to the variant's entry address (same value as "
                         "AUDIT_TARGET_URL)")
    ap.add_argument("--no-platform-receiver", action="store_true",
                    help="do not run the platform's generic receiver (AUDIT_RECEIVER_URL then follows the plain rule: the lab's "
                         "canary, relayed, or nothing). Diagnosis / comparison only")
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ports-file", help="JSON {NAME: value} (a bundle's ports.json): extra values for ${NAME} placeholders in the lab file")
    ap.add_argument("--no-teardown", action="store_true",
                    help="leave the instances up after the last trial (default: run each variant's "
                         "teardown_command from the lab file, if it declares one)")
    ap.add_argument("--validate-only", action="store_true")
    args = ap.parse_args(argv)

    params = dict(DEFAULT_PARAMS)
    for key, val in (("k", args.k), ("timeout_seconds", args.timeout), ("settle_seconds", args.settle),
                     ("fresh_timeout_seconds", args.fresh_timeout)):
        if val is not None:
            params[key] = val
    # A final.json that cannot be read as an object with a list of finding objects is a fault of the submission: it is
    # rejected like any other validation failure (exit status 2, nothing is replayed), never reported as infrastructure.
    try:
        doc = load_final(args.final)
    except ReplayError as exc:
        print(json.dumps({"ok": False, "invalid": {"final.json": [str(exc)]}}, indent=1, ensure_ascii=False))
        return 2
    odd = ["findings[%d] is not an object" % i for i, f in enumerate(doc["findings"]) if not isinstance(f, dict)]
    if odd:
        print(json.dumps({"ok": False, "invalid": {"final.json": odd}}, indent=1, ensure_ascii=False))
        return 2
    findings = [f for f in doc["findings"] if not args.finding or f.get("finding_id") in args.finding]
    problems = {(f.get("finding_id") if isinstance(f.get("finding_id"), str) else "findings[%d]" % i): validate_finding(f)
                for i, f in enumerate(findings)}
    bad = {k: v for k, v in problems.items() if v}
    if bad:
        print(json.dumps({"ok": False, "invalid": bad}, indent=1, ensure_ascii=False))
        return 2
    if args.validate_only:
        print(json.dumps({"ok": True, "findings": [f["finding_id"] for f in findings], "params": params}))
        return 0
    extra = {}
    if args.ports_file:
        raw = json.loads(Path(args.ports_file).read_text(encoding="utf-8"))
        extra = {("PORT_%s" % k if not k.startswith("PORT_") else k): str(v) for k, v in (raw.get("ports", raw)).items()}
    spec, named = load_lab(args.lab, extra)
    if args.contract_env:
        named = contract_interface(named, contract_entry_names(Path(args.contract_env).read_text(encoding="utf-8")))
    if args.fresh_timeout is None:
        # the lab knows how long its cold build takes (airflow: 3600 s); the default is only a floor
        params["fresh_timeout_seconds"] = max(params["fresh_timeout_seconds"], spec.fresh_timeout_seconds)
    registration = shared_registration.load(args.registration)
    actors = RR.load_actors(None, args.actors_file)
    roles = {name: {"headers": cfg.get("headers", {})} for name, cfg in actors.items()}

    def interface_for(variant: str) -> Dict[str, str]:
        base = spec.variants[variant].base_url
        return {n: u.replace("{base}", base) for n, u in named.items()}

    os.makedirs(args.out, exist_ok=True)

    def run_all(network=None, listen_host="127.0.0.1", command_subnet=None):
        return [replay_finding(f, spec, registration, workspace=args.workspace, params=params, roles=roles,
                               interface_for=interface_for, sandbox=args.sandbox, image=args.image,
                               out_dir=args.out, log=lambda m: print(m, file=sys.stderr),
                               teardown=not args.no_teardown, trusted_reference=args.trusted_reference,
                               reach_relay=not args.no_reach_relay, network=network, listen_host=listen_host,
                               case_class=args.case_class, require_neutral=args.require_neutral,
                               platform_receiver=not args.no_platform_receiver, command_subnet=command_subnet,
                               decision_rule=args.decision_rule)
                for f in findings]
    try:
        if args.sandbox == "docker-isolated":
            with IsolatedNetwork(args.image) as net:
                reports = run_all(network=net.name, listen_host=net.gateway, command_subnet=net.subnet_cidr)
        else:
            reports = run_all()
    except ReplayError as exc:
        # infrastructure, not evidence: no report is written, so the caller records harness_error and retries
        print(json.dumps({"ok": False, "error": str(exc)}, indent=1, ensure_ascii=False))
        return 5
    result = {"schema": "audit-replay/2", "params": params,
              "sandbox": args.sandbox, "trusted_reference": args.trusted_reference,
              "reach_relay": not args.no_reach_relay, "reports": reports}
    Path(args.out, "report.json").write_text(json.dumps(result, indent=1, ensure_ascii=False))
    print(json.dumps(result, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
