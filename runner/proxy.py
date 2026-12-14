#!/usr/bin/env python3
"""Host-side model proxy for one run (stdlib only).

The agent container can reach only this proxy (through a TCP relay on the run network). The proxy
  * accepts only POST /v1/messages and POST /v1/messages/count_tokens, only from a client that presents the per-run client token;
  * adds the real authorization itself, read at request time from the Claude Code login file or from --api-key-env (the credential never enters the container);
  * forwards to the model endpoint (default api.anthropic.com), through an outbound HTTP proxy (CONNECT) if one is configured;
  * counts /v1/messages requests, answers 403 itself beyond the cap, and writes one ledger line per request.

usage: proxy.py --listen HOST:PORT --client-token-file F --ledger L --state S [--cap N] [--t0-file F] [--credentials F | --api-key-env VAR]
                [--upstream URL] [--upstream-proxy HOST:PORT] [--capture-dir D] [--hold-usage-limit --limit-file F]
Options: --capture-dir keeps every raw request body and response (gzip) for later inspection; --hold-usage-limit holds a request refused for the
account's usage limit until the reset instead of passing the 429 on (the runner freezes the agent meanwhile). The ledger also records the
quota response headers (field rl) and flags requests that carry the CLI's usage-limit texts or header (the header is dropped).
Never prints, logs or copies the credential. If the token is expired it answers 503 and sets "token_expired" in the state
file; it never refreshes the token.
"""
import argparse, base64, gzip, hashlib, http.client, json, os, re, sys, threading, time
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--listen", required=True)
ap.add_argument("--client-token-file", required=True)
ap.add_argument("--ledger", required=True)
ap.add_argument("--state", required=True)
ap.add_argument("--cap", type=int, default=1500)
ap.add_argument("--t0-file", default=None, help="file holding the run start epoch (written by the runner when the agent starts); offsets are relative to it")
ap.add_argument("--credentials", default=os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude"), ".credentials.json"), help="Claude Code login file")
ap.add_argument("--upstream-proxy", default="", help="host:port of an HTTP proxy to tunnel through (CONNECT); empty = direct. A proxy URL with credentials goes in the environment variable CP_OUTBOUND_PROXY_URL instead")
ap.add_argument("--upstream", default="https://api.anthropic.com", help="model endpoint (Anthropic Messages API): http(s)://host[:port][/path prefix]; a trailing / is ignored")
ap.add_argument("--api-key-env", default=None, help="use the key in this environment variable instead of the Claude Code login file")
ap.add_argument("--auth-style", choices=("x-api-key", "bearer"), default="x-api-key", help="header that carries --api-key-env's key")
ap.add_argument("--capture-dir", default=None, help="store every raw request body and raw response (gzip) in this directory")
ap.add_argument("--hold-usage-limit", action="store_true", help="on a usage-limit refusal (429, unified status rejected) hold the request until the reset instead of passing the 429 on")
ap.add_argument("--limit-file", default=None, help="with --hold-usage-limit: state file for the runner (it freezes the agent container while holding > 0)")
ap.add_argument("--hold-max", type=float, default=6 * 3600, help="longest usage-limit wait the proxy holds a request for; beyond it the 429 is passed on")
ap.add_argument("--hold-margin", type=float, default=60, help="seconds after the reported reset before the held request is sent again")
ap.add_argument("--first-request", default=None, help="write tool names / thinking / output_config / max_tokens of the first counted request here (no prompt text)")
A = ap.parse_args()

HOST, PORT = A.listen.rsplit(":", 1)
UP_HOST, UP_PORT = (A.upstream_proxy or ":").rsplit(":", 1)
# an authenticating outbound proxy is taken from the environment (never argv, never logged)
TUNNEL_HDR = {}
_pu = os.environ.pop("CP_OUTBOUND_PROXY_URL", "")
if _pu:
    _sp = urlsplit(_pu)
    UP_HOST, UP_PORT = _sp.hostname, str(_sp.port or 80)
    A.upstream_proxy = "%s:%s" % (UP_HOST, UP_PORT)
    if _sp.username is not None:
        TUNNEL_HDR["Proxy-Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (unquote(_sp.username), unquote(_sp.password or ""))).encode()).decode()
    del _sp
del _pu
CAP_DIR = A.capture_dir
if CAP_DIR:
    os.makedirs(CAP_DIR, exist_ok=True)
_eu = urlsplit(A.upstream.strip())
if _eu.scheme not in ("http", "https") or not _eu.hostname:
    sys.exit("proxy.py: --upstream must be http://HOST[:PORT][/PATH] or https://HOST[:PORT][/PATH], got %r" % A.upstream)
UP_TLS = _eu.scheme == "https"
EP_HOST = _eu.hostname
EP_PORT = _eu.port or (443 if UP_TLS else 80)
EP_PATH = _eu.path.rstrip("/")             # an endpoint under a path prefix (gateway): prepended to /v1/messages
del _eu
CLIENT_TOKEN = open(A.client_token_file).read().strip()
T_PROXY = time.time()
_T0 = [None]
LOCK = threading.Lock()
S = {"n": 0, "refused": 0, "denied": 0, "t_first": None, "token_expired": False, "upstream_401": 0, "last_t": None}
ALLOWED = {"/v1/messages": True, "/v1/messages/count_tokens": False}      # path -> counted
HOLD = {"seq": 0, "active": 0}


def connect():
    """a connection to the model endpoint: direct, or through the outbound proxy with CONNECT (for https and http endpoints alike)"""
    cls = http.client.HTTPSConnection if UP_TLS else http.client.HTTPConnection
    if A.upstream_proxy:                        # --upstream-proxy "" = direct
        c = cls(UP_HOST, int(UP_PORT), timeout=900)
        c.set_tunnel(EP_HOST, EP_PORT, headers=TUNNEL_HDR or None)
        return c
    return cls(EP_HOST, EP_PORT, timeout=900)


class Canned:
    """an upstream response already read (a usage-limit 429 passed on after all)"""
    def __init__(self, status, headers, body):
        self.status, self._h, self._b = status, headers, body

    def getheaders(self):
        return self._h

    def read1(self, n=65536):
        b, self._b = self._b, b""
        return b


LIMIT_LOCK = threading.Lock()


def limit_state(**kw):
    """holding > 0: a request is held for a usage-limit reset; the runner freezes the agent container until holding == 0.
    Several request threads may hold at once: one writer at a time, each through its own temporary file."""
    if not A.limit_file:
        return
    with LIMIT_LOCK:
        tmp = "%s.%d.%d.tmp" % (A.limit_file, os.getpid(), threading.get_ident())
        with open(tmp, "w") as f:
            json.dump({"t": round(time.time(), 3), **kw}, f)
        os.replace(tmp, A.limit_file)


def reset_of(h):
    for k in ("anthropic-ratelimit-unified-reset", "anthropic-ratelimit-unified-5h-reset", "anthropic-ratelimit-unified-7d-reset"):
        try:
            return float(h[k])
        except (KeyError, ValueError):
            pass
    try:
        return time.time() + float(h["retry-after"])
    except (KeyError, ValueError):
        return None
USAGE_NOTE = re.compile(rb"Usage limit (?:reached|approaching)|Checkpoint now: finish the|usage limit has reset|usage is available again before the usage-limit reset")
DROP_REQ = {"host", "authorization", "x-api-key", "accept-encoding", "content-length", "connection", "proxy-connection",
            "transfer-encoding", "keep-alive", "te", "upgrade"}


def write_state():
    tmp = A.state + ".tmp"
    with open(tmp, "w") as f:
        json.dump(S, f)
    os.replace(tmp, A.state)


def off(t):
    if _T0[0] is None and A.t0_file and os.path.exists(A.t0_file):
        try:
            _T0[0] = float(open(A.t0_file).read())
        except ValueError:
            pass
    return round(t - (_T0[0] or T_PROXY), 2)


def ledger(rec):
    rec["t"] = round(time.time(), 3)
    with LOCK:
        with open(A.ledger, "a") as f:
            f.write(json.dumps(rec) + "\n")


def auth_headers(token):
    """the authorization header(s) for one credential value"""
    if A.api_key_env and A.auth_style != "bearer":
        return {"x-api-key": token}
    return {"authorization": "Bearer " + token}


def access_token():
    """(token, None) or (None, reason).  Read at request time; no refresh."""
    if A.api_key_env:
        k = os.environ.get(A.api_key_env)
        return (k, None) if k else (None, "api_key_env_unset")
    try:
        o = json.load(open(A.credentials))["claudeAiOauth"]
        if o["expiresAt"] / 1000.0 < time.time() + 30:
            return None, "token_expired"
        return o["accessToken"], None
    except Exception as e:
        return None, "credentials_unreadable:%s" % type(e).__name__


class Usage:
    """Collect model id, usage and stop_reason from an SSE stream or a JSON body, incrementally."""
    def __init__(self, stream):
        self.stream, self.buf, self.model, self.usage, self.stop, self.err, self.raw = stream, b"", None, {}, None, None, b""

    def feed(self, chunk):
        if not self.stream:
            if len(self.raw) < 4 << 20:
                self.raw += chunk
            return
        self.buf += chunk
        *lines, self.buf = self.buf.split(b"\n")
        for ln in lines:
            if not ln.startswith(b"data:"):
                continue
            try:
                d = json.loads(ln[5:])
            except ValueError:
                continue
            t = d.get("type")
            if t == "message_start":
                m = d.get("message") or {}
                self.model = m.get("model")
                self.usage.update(m.get("usage") or {})
            elif t == "message_delta":
                self.usage.update(d.get("usage") or {})
                self.stop = (d.get("delta") or {}).get("stop_reason") or self.stop
            elif t == "error":
                self.err = d.get("error")

    def finish(self):
        if not self.stream and self.raw:
            try:
                d = json.loads(self.raw)
                self.model, self.usage = d.get("model"), d.get("usage") or {}
                self.stop = d.get("stop_reason")
                if d.get("type") == "error":
                    self.err = d.get("error")
                elif "input_tokens" in d and not self.usage:
                    self.usage = {"input_tokens": d["input_tokens"]}
            except ValueError:
                self.err = {"unparsed": self.raw[:200].decode("latin1")}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"      # response is delimited by close; no keep-alive state to manage
    server_version = "cpproxy"

    def log_message(self, *a):
        pass

    def reply(self, code, body):
        b = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.refuse("method_not_allowed", 405)

    do_PUT = do_DELETE = do_PATCH = do_GET

    def refuse(self, why, code):
        t = time.time()
        with LOCK:
            S["denied"] += 1
            write_state()
        ledger({"n": None, "t_offset": off(t), "method": self.command, "path": self.path.split("?")[0], "status": code,
                "counted": False, "refused": why})
        self.reply(code, {"type": "error", "error": {"type": "proxy_refused", "message": why}})

    def upstream_with_hold(self, body, hdr, rec, ordinal):
        """send the request; on a usage-limit refusal (429, unified status rejected) do not pass it on: hold the request
        until the reported reset (+ margin) and send it again, so the agent sees one slow request instead of an error."""
        in_hold, held = False, 0.0
        try:
            while True:
                c = connect()
                c.request("POST", EP_PATH + self.path, body=body, headers=hdr)
                r = c.getresponse()
                h = {k.lower(): v for k, v in r.getheaders()}
                if not (A.hold_usage_limit and r.status == 429 and h.get("anthropic-ratelimit-unified-status") == "rejected"):
                    return r
                raw = r.read()
                rec.setdefault("limit_429s", []).append({k: v for k, v in h.items() if k.startswith("anthropic-ratelimit") or k in ("retry-after", "request-id")})
                reset, why = reset_of(h), "usage_limit"
                if reset is None or reset - time.time() > A.hold_max or held > A.hold_max:
                    rec["hold_gave_up"] = True
                    return Canned(r.status, r.getheaders(), raw)
                with LOCK:
                    HOLD["seq"] += 1
                    if not in_hold:
                        HOLD["active"] += 1
                        in_hold = True
                    seq, active = HOLD["seq"], HOLD["active"]
                t_h = time.time()
                until = reset + (A.hold_margin if why == "usage_limit" else 5)
                limit_state(holding=active, seq=seq, n=ordinal, reason=why, reset=reset, until=round(until, 1))
                while time.time() < until:
                    time.sleep(min(30.0, max(0.5, until - time.time())))
                held += time.time() - t_h
                rec.setdefault("holds", []).append({"reason": why, "reset": reset, "held_s": round(time.time() - t_h, 1)})
                token, terr = access_token()          # the hold can outlast the access token read before it: read it again
                if token is None:
                    rec["hold_gave_up"] = "credential after hold: %s" % terr
                    return Canned(r.status, r.getheaders(), raw)
                hdr.update(auth_headers(token))
                del token
        finally:
            if in_hold:
                with LOCK:
                    HOLD["active"] -= 1
                    active = HOLD["active"]
                limit_state(holding=active, seq=HOLD["seq"], n=ordinal, released=True)

    def do_POST(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        tok = (self.headers.get("authorization", "")[7:] or self.headers.get("x-api-key", "")).strip()
        if tok != CLIENT_TOKEN:
            return self.refuse("bad_client_token", 401)
        if path not in ALLOWED:
            return self.refuse("path_not_allowed", 403)
        counted = ALLOWED[path]
        t_req = time.time()
        with LOCK:
            if counted:
                if A.cap > 0 and S["n"] >= A.cap:
                    S["refused"] += 1
                    write_state()
                    over = True
                else:
                    S["n"] += 1
                    S["t_first"] = S["t_first"] or t_req
                    S["last_t"] = t_req
                    ordinal = S["n"]
                    write_state()
                    over = False
            else:
                over, ordinal = False, None
        if counted and over:
            ledger({"n": None, "t_offset": off(t_req), "path": path, "status": 403, "counted": False, "refused": "request_cap_reached"})
            return self.reply(403, {"type": "error", "error": {"type": "request_cap_reached", "message": "the run's model request cap (%d) is reached" % A.cap}})
        token, why = access_token()
        if token is None:
            with LOCK:
                S["token_expired"] = True
                if counted:
                    S["n"] -= 1                      # never sent: not a model request
                write_state()
            ledger({"n": None, "t_offset": off(t_req), "path": path, "status": 503, "counted": False, "refused": why})
            return self.reply(503, {"type": "error", "error": {"type": "proxy_credentials", "message": why}})
        # never ask for the usage-limit grace window (CC sends this only behind a feature flag the sandbox cannot fetch); log if seen
        usage_limit_hdr = self.headers.get("anthropic-usage-limit")
        hdr = {k: v for k, v in self.headers.items() if k.lower() not in DROP_REQ and k.lower() not in ("anthropic-beta", "anthropic-usage-limit")}
        betas = [b.strip() for b in (self.headers.get("anthropic-beta") or "").split(",") if b.strip()]
        if not A.api_key_env and "oauth-2025-04-20" not in betas:
            betas.append("oauth-2025-04-20")
        hdr.update(auth_headers(token))
        if betas:
            hdr["anthropic-beta"] = ",".join(betas)
        hdr["accept-encoding"] = "identity"
        del token
        rec = {"n": ordinal, "t_offset": off(t_req), "path": path, "counted": counted, "status": None, "model": None,
               "req_model": None, "stream": None, "usage": None, "stop_reason": None}
        if usage_limit_hdr is not None:
            rec["usage_limit_hdr_dropped"] = usage_limit_hdr[:40]
        if USAGE_NOTE.search(body or b""):
            rec["usage_limit_note_in_request"] = True       # CC's usage-limit wrap-up / resume texts must never reach the model
        try:
            j = json.loads(body) if body else {}
            rec["req_model"], rec["stream"] = j.get("model"), bool(j.get("stream"))
        except ValueError:
            j = {}
        if counted and ordinal == 1 and A.first_request and j:
            try:
                sysv = j.get("system")
                json.dump({"model": j.get("model"), "tools": [t.get("name") for t in j.get("tools") or [] if isinstance(t, dict)],
                           "thinking": j.get("thinking"), "output_config": j.get("output_config"), "max_tokens": j.get("max_tokens"),
                           "system_sha256": hashlib.sha256(json.dumps(sysv, sort_keys=True).encode()).hexdigest(),
                           "context_management": j.get("context_management"), "anthropic_beta": hdr.get("anthropic-beta")},
                          open(A.first_request, "w"), indent=1)
            except Exception:
                pass
        u = Usage(bool(j.get("stream")))
        capf = None
        if CAP_DIR:
            try:
                tag = ("%06d" % ordinal) if ordinal else ("x%d-%d" % (int(t_req * 1000), threading.get_ident() % 100000))
                with gzip.open(os.path.join(CAP_DIR, tag + ".req.json.gz"), "wb", compresslevel=6) as g:
                    g.write(body)
                capf = gzip.open(os.path.join(CAP_DIR, tag + ".resp.gz"), "wb", compresslevel=6)
                rec["io"] = tag
                rec["req_bytes"], rec["req_sha256"] = len(body), hashlib.sha256(body).hexdigest()
                rec["n_messages"] = len(j.get("messages") or [])
                rec["n_tools"] = len(j.get("tools") or [])
                rec["max_tokens"] = j.get("max_tokens")
            except Exception as e:
                rec["capture_error"] = type(e).__name__
        try:
            r = self.upstream_with_hold(body, hdr, rec, ordinal)
            rec["status"] = r.status
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() in ("content-type", "request-id", "anthropic-ratelimit-requests-remaining", "retry-after", "x-should-retry"):
                    self.send_header(k, v)
                if k.lower().startswith("anthropic-ratelimit") or k.lower() in ("retry-after", "request-id"):   # quota telemetry
                    rec.setdefault("rl", {})[k.lower()] = v
            self.end_headers()
            while True:
                chunk = r.read1(65536)
                if not chunk:
                    break
                u.feed(chunk)
                if capf:
                    capf.write(chunk)
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception as e:
            rec["error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
            if rec["status"] is None:
                rec["status"] = 502
                try:
                    self.reply(502, {"type": "error", "error": {"type": "proxy_upstream", "message": type(e).__name__}})
                except Exception:
                    pass
        finally:
            try:
                u.finish()
            except Exception:
                pass
            if capf:
                try:
                    capf.close()
                except Exception:
                    pass
            rec.update({"model": u.model, "usage": u.usage or None, "stop_reason": u.stop, "dur_s": round(time.time() - t_req, 2)})
            if u.err:
                rec["api_error"] = {k: str(v)[:200] for k, v in (u.err.items() if isinstance(u.err, dict) else [("e", u.err)])}
            if rec["status"] == 401:
                with LOCK:
                    S["upstream_401"] += 1
                    write_state()
            if rec["status"] and rec["status"] >= 400 and not u.err and not u.stream:
                rec["api_error"] = {"body": u.raw[:300].decode("latin1")}
            ledger(rec)


class Srv(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


if __name__ == "__main__":
    write_state()
    srv = Srv((HOST, int(PORT)), H)
    print("listening %s:%s" % (HOST, PORT), flush=True)
    srv.serve_forever()
