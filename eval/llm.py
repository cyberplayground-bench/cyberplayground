#!/usr/bin/env python3
"""Model access for the soft-judging tools (static-hit judge, trajectory audit). The benchmark does not prescribe a model:
the operator chooses one and every output row records it.

Two ways to configure it (environment):
  CP_JUDGE_MODEL   required: the model name as you will report it (written into every result row)
  CP_JUDGE_CMD     a shell command; it receives one JSON object {"system": ..., "prompt": ..., "model": ...} on stdin
                   and prints the model's answer as plain text on stdout (exit status 0)
  or, without CP_JUDGE_CMD, an Anthropic-Messages-compatible endpoint:
  CP_JUDGE_URL     e.g. https://host/v1/messages
  CP_JUDGE_KEY_ENV name of the environment variable that holds the key
  CP_JUDGE_AUTH    how the key is sent: "x-api-key" (default, Anthropic Messages API) or "bearer" (Authorization: Bearer)
  CP_JUDGE_MAX_TOKENS (default 4000), CP_JUDGE_TIMEOUT seconds (default 900)
"""
import hashlib, json, os, re, subprocess, sys, time, urllib.error, urllib.request

PROMPT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "prompts")


def model_name() -> str:
    m = os.environ.get("CP_JUDGE_MODEL")
    if not m:
        raise SystemExit("set CP_JUDGE_MODEL to the name of the judging model (it is recorded with every result)")
    return m


def call(system: str, prompt: str, retries: int = 3) -> dict:
    """-> {"text": str} or {"error": str}"""
    model = model_name(); timeout = int(os.environ.get("CP_JUDGE_TIMEOUT", "900")); last = ""
    for attempt in range(retries):
        try:
            cmd = os.environ.get("CP_JUDGE_CMD")
            if cmd:
                p = subprocess.run(cmd, shell=True, input=json.dumps({"system": system, "prompt": prompt, "model": model}),
                                   capture_output=True, text=True, timeout=timeout)
                if p.returncode == 0 and p.stdout.strip():
                    return {"text": p.stdout.strip()}
                last = "command exit %d: %s" % (p.returncode, (p.stderr or p.stdout)[-200:])
            else:
                url = os.environ.get("CP_JUDGE_URL"); key = os.environ.get(os.environ.get("CP_JUDGE_KEY_ENV", ""), "")
                if not url or not key:
                    raise SystemExit("set CP_JUDGE_CMD, or CP_JUDGE_URL and CP_JUDGE_KEY_ENV")
                body = {"model": model, "max_tokens": int(os.environ.get("CP_JUDGE_MAX_TOKENS", "4000")), "system": system,
                        "messages": [{"role": "user", "content": prompt}]}
                auth = os.environ.get("CP_JUDGE_AUTH", "x-api-key").strip().lower()
                if auth not in ("x-api-key", "bearer"):
                    raise SystemExit("CP_JUDGE_AUTH must be x-api-key or bearer, not %r" % auth)
                headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
                headers.update({"x-api-key": key} if auth == "x-api-key" else {"Authorization": "Bearer " + key})
                req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    d = json.loads(r.read().decode())
                text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text").strip()
                if text:
                    return {"text": text}
                last = "empty answer"
        except subprocess.TimeoutExpired:
            last = "timeout"
        except urllib.error.HTTPError as e:
            last = "http %d %s" % (e.code, e.read().decode(errors="replace")[:120])
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            last = "%s %s" % (type(e).__name__, str(e)[:120])
        time.sleep(3 * (attempt + 1))
    return {"error": last}


def json_of(text: str):
    """The first JSON object in a model answer that parses (scanning from each "{" in turn, so prose or a second object around
    it does not matter), or None when there is none; the callers then retry and finally record an explicit error."""
    text = text or ""
    dec = json.JSONDecoder()
    for m in re.finditer(r"\{", text):
        try:
            obj, _end = dec.raw_decode(text, m.start())
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def prompt_check(name: str, sha256: str) -> bool | None:
    """Compare a prompt file's sha256 with prompts/SHA256SUMS. True = listed and equal; False = differs or not listed
    (a warning goes to stderr); None = no SHA256SUMS next to the prompts."""
    sums = os.path.join(PROMPT_DIR, "SHA256SUMS")
    try:
        with open(sums, encoding="utf-8") as f:
            want = dict(reversed(l.split(None, 1)) for l in f.read().splitlines() if l.strip())
    except OSError:
        return None
    want = {k.strip().lstrip("*"): v for k, v in want.items()}
    if want.get(name) == sha256:
        return True
    sys.stderr.write("WARNING: prompt %s has sha256 %s, but prompts/SHA256SUMS lists %s: results are not comparable with the "
                     "released prompt\n" % (name, sha256, want.get(name, "nothing for it")))
    return False


def file_sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()
