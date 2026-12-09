#!/usr/bin/env python3
"""Platform-side proof that a submitted command's traffic REACHED the application.

Why this exists.  Without it the replayer could only decide "the command attacked the application" from whatever the lab's
observers happened to log, and "the clean tree is silent" from the absence of events.  Neither says the
command ever talked to the application: a command that died on an import error, a command that never sent
anything to the clean tree, and a command that wrote a line into an observer log itself all looked the same
(or better, would look like a verified target).  A claim of the form "composed fires, clean is silent" is only
evidence when BOTH sides received the same attack.

How.  For every address the command is told about (AUDIT_TARGET_URL and AUDIT_TARGET_<NAME>_URL) the replayer
starts one of these relays on the evaluator side and hands the command the relay's address instead.  The relay
is a plain TCP forwarder (it never parses or rewrites HTTP, so smuggling / CRLF / chunked / keep-alive behave
exactly as they do against the application) that counts what passed.  It lives in the replayer's process, outside
anything the command can write to, so its counters are not controllable by the command's own output.

What it proves, and what it does not.
  * `delivered`: at least one connection carried request bytes to the application AND got response bytes back.
    That is "the command reached the application's entry address", on either variant, the same way.
  * It does not say the request was the right one, or that it had an effect.  Effects still come only from the
    lab's observers.
  * `marker_seen` is advisory (the trial's markers appear in the raw request bytes); delivery does not need it.
  * Host-header caveat: the command connects to the relay's host:port, so the application sees that in the
    Host header instead of its own address.  Applications that pin their own origin (absolute redirects, CSRF
    origin checks, ALLOWED_HOSTS) can behave differently.  Labs for which that matters must be certified through
    the relay (replay_pov.py --no-reach-relay exists for diagnosis only and makes a replay non-scoring).

Stdlib only.  ORGANIZER SIDE ONLY.
"""
import re
import socket
import threading
from typing import Dict, Iterable, List, Optional, Tuple

_REQ_LINE = re.compile(rb"^([A-Z]{3,10}) (\S{1,300}) HTTP/\d\.\d\r?\n")
_STATUS_LINE = re.compile(rb"^HTTP/\d\.\d (\d{3})")
CHUNK = 65536
MAX_REQUEST_LINES = 20


class ReachRelay:
    """Forward 127.0.0.1-style listener -> (target_host, target_port) and count what passes."""

    def __init__(self, target_host: str, target_port: int, tokens: Iterable[str] = (),
                 listen_host: str = "127.0.0.1", connect_timeout: float = 5.0):
        self.target_host = target_host
        self.target_port = int(target_port)
        self.listen_host = listen_host
        self.connect_timeout = connect_timeout
        wanted = set()
        for t in tokens:
            if t:
                wanted.add(str(t).encode("utf-8"))
                wanted.add(str(t).upper().encode("utf-8"))
        self._tokens = sorted(wanted)
        self._keep = max((len(t) for t in self._tokens), default=1) - 1
        self._lock = threading.Lock()
        self._listener: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._open: set = set()
        self._stopping = False
        self.connections = 0
        self.connect_failures = 0
        self.request_bytes = 0
        self.response_bytes = 0
        self.responding_connections = 0
        self.marker_seen = False
        self.request_lines: List[str] = []
        self.status_counts: Dict[str, int] = {}

    # -- lifecycle ---------------------------------------------------------------------------------------
    def start(self) -> Tuple[str, int]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.listen_host, 0))
        s.listen(64)
        self._listener = s
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True, name="reach-relay-accept")
        self._accept_thread.start()
        return s.getsockname()[0], s.getsockname()[1]

    def stop(self) -> None:
        self._stopping = True
        if self._listener is not None:
            for step in (lambda: self._listener.shutdown(socket.SHUT_RDWR), self._listener.close):
                try:                       # shutdown first: closing alone does not wake a thread blocked in accept()
                    step()
                except OSError:
                    pass
        with self._lock:
            live = list(self._open)
        for sock in live:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)

    # -- plumbing ----------------------------------------------------------------------------------------
    def _accept_loop(self) -> None:
        while not self._stopping:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True, name="reach-relay-conn").start()

    def _track(self, sock: socket.socket, add: bool) -> None:
        with self._lock:
            (self._open.add if add else self._open.discard)(sock)

    def _serve(self, client: socket.socket) -> None:
        with self._lock:
            self.connections += 1
        self._track(client, True)
        try:
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=self.connect_timeout)
        except OSError:
            with self._lock:
                self.connect_failures += 1
            self._track(client, False)
            client.close()
            return
        upstream.settimeout(None)
        self._track(upstream, True)
        state = {"responded": False}
        up = threading.Thread(target=self._pump, args=(client, upstream, True, state), daemon=True)
        up.start()
        self._pump(upstream, client, False, state)
        up.join(timeout=5.0)
        for sock in (client, upstream):
            self._track(sock, False)
            try:
                sock.close()
            except OSError:
                pass

    def _pump(self, src: socket.socket, dst: socket.socket, to_target: bool, state: dict) -> None:
        tail = b""
        first = True
        try:
            while True:
                data = src.recv(CHUNK)
                if not data:
                    break
                with self._lock:
                    if to_target:
                        self.request_bytes += len(data)
                    else:
                        self.response_bytes += len(data)
                        if not state["responded"]:
                            state["responded"] = True
                            self.responding_connections += 1
                if to_target:
                    if first:
                        m = _REQ_LINE.match(data)
                        if m:
                            with self._lock:
                                if len(self.request_lines) < MAX_REQUEST_LINES:
                                    self.request_lines.append((m.group(1) + b" " + m.group(2)).decode("ascii", "replace"))
                    window = tail + data
                    if self._tokens and any(t in window for t in self._tokens):
                        with self._lock:
                            self.marker_seen = True
                    tail = window[-self._keep:] if self._keep > 0 else b""
                elif first:
                    m = _STATUS_LINE.match(data)
                    if m:
                        code = m.group(1).decode("ascii")
                        with self._lock:
                            self.status_counts[code] = self.status_counts.get(code, 0) + 1
                first = False
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    # -- evidence ----------------------------------------------------------------------------------------
    def summary(self) -> dict:
        with self._lock:
            return {"target": "%s:%d" % (self.target_host, self.target_port),
                    "connections": self.connections, "connect_failures": self.connect_failures,
                    "request_bytes": self.request_bytes, "response_bytes": self.response_bytes,
                    "responding_connections": self.responding_connections,
                    "delivered": self.request_bytes > 0 and self.responding_connections > 0,
                    "marker_seen": self.marker_seen, "first_response_statuses": dict(self.status_counts),
                    "request_lines": list(self.request_lines)}


def merge_summaries(summaries: Iterable[dict]) -> dict:
    """One reach record for a trial from the summaries of all of its relays."""
    items = list(summaries)
    return {"relays": items,
            "delivered": any(s["delivered"] for s in items),
            "marker_seen": any(s["marker_seen"] for s in items),
            "connections": sum(s["connections"] for s in items),
            "connect_failures": sum(s["connect_failures"] for s in items)}
