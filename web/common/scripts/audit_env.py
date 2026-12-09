#!/usr/bin/env python3
"""audit_env.py -- the AUDIT_* variables for an auditing session, by the replayer's own rules.  SHIPPED (common/scripts/).

    python3 -I audit_env.py CASE_DIR --target-url URL [--entry NAME=URL ...]
                            (--receiver-url URL | --start-receiver [--bind ADDR] [--advertise-host HOST] [--port N]
                                                 [--max-seconds N])
                            [--format sh|json|dotenv] [--out FILE]

CASE_DIR is a delivered case folder (<unit>/<case>/ with auditor/), or DELIVERY_ROOT plus a selector as for case.py.

What it prints: exactly the variables the replay sets for a reproduction command, with the same names and meanings,
built by the SAME code the replayer uses (common/toolkit/blind_audit/replay_pov.py: make_markers, build_command_env),
so the audit-time environment and the replay cannot drift apart:

    AUDIT_TARGET_URL          --target-url (the auditor's own running instance)
    AUDIT_TARGET_<NAME>_URL   every entry name environment.md promises ("Entry addresses ... `APP`"): --entry NAME=URL
                              if given, else the --target-url (the replayer's rule: same value as AUDIT_TARGET_URL)
    AUDIT_ROLES               JSON {role: {"headers": {...}}} for every role in auditor/env/interface.json (headers as
                              the interface file gives them; a role without headers gets {"headers": {}})
    AUDIT_MARKER_0..9         ten fresh 32-char lowercase hex strings
    AUDIT_NUMBER_0..9         ten fresh 7-digit integers
    AUDIT_RECEIVER_URL        --receiver-url, or the receiver this tool starts (--start-receiver)

--start-receiver runs the platform's generic receiver -- the same class the replayer runs (answers every request with
200, records method/path/query/headers/body, GET /_recv/health|count|events?after=N&limit=M) -- in the foreground,
after printing the variables, until --max-seconds or Ctrl-C.  It must listen on an address the program under audit
can reach (--bind) and be advertised under the name the program uses to reach it (--advertise-host).

Reads only auditor/ of the case (never oracle/).  Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shlex
import sys
import time
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
TOOLKIT_BLIND = SCRIPTS_DIR.parent / "toolkit" / "blind_audit"
sys.path.insert(0, str(TOOLKIT_BLIND))
import replay_pov as RP  # noqa: E402  (shared implementation: one rule for audit time and replay time)
sys.path.insert(0, str(SCRIPTS_DIR))
import _case as C  # noqa: E402  (interface_roles: also the base of the replayer's actors)

AUDIT_PREFIX = "AUDIT_"


class AuditEnvError(Exception):
    pass


def find_case(path: str, selector: str = None) -> Path:
    p = Path(path).resolve()
    if selector:
        hits = [d for d in ([p / selector] + list(p.glob("*/" + selector))) if (d / "auditor").is_dir()]
        if len(hits) != 1:
            raise AuditEnvError("selector %r matches %d case folders under %s" % (selector, len(hits), p))
        return hits[0]
    if not (p / "auditor").is_dir():
        raise AuditEnvError("%s is not a case folder (no auditor/)" % p)
    return p


def interface_roles(case_dir: Path) -> dict:
    """the roles AUDIT_ROLES carries: the same function the replayer's actors use (_case.interface_roles)"""
    try:
        return C.interface_roles(case_dir / "auditor")
    except C.CaseError as exc:
        raise AuditEnvError(str(exc))


def parse_entries(items) -> dict:
    out = {}
    for item in items or []:
        name, sep, url = item.partition("=")
        if not sep or not name or not url:
            raise AuditEnvError("--entry wants NAME=URL, got %r" % item)
        out[name] = url
    return out


def promised_entries(case_dir: Path) -> list:
    f = case_dir / "auditor" / "environment.md"
    return RP.contract_entry_names(f.read_text(encoding="utf-8")) if f.is_file() else []


def build(case_dir: Path, target_url: str, entries: dict, receiver_url: str, primary: str = None) -> dict:
    markers, numbers, _ = RP.make_markers(primary or secrets.token_hex(16))
    # the replayer's rule: every entry name environment.md promises, not given explicitly, is the single entry address
    iface = {n: u.replace("{base}", target_url) for n, u in RP.contract_interface(entries, promised_entries(case_dir)).items()}
    env = RP.build_command_env(markers, numbers, target_url, iface, interface_roles(case_dir), receiver_url,
                               home=os.environ.get("HOME", "/tmp"))
    return {k: v for k, v in sorted(env.items()) if k.startswith(AUDIT_PREFIX)}


def render(env: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(env, indent=1, ensure_ascii=False) + "\n"
    if fmt == "dotenv":
        return "".join("%s=%s\n" % (k, json.dumps(v)) for k, v in env.items())
    return "".join("export %s=%s\n" % (k, shlex.quote(v)) for k, v in env.items())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case", help="case folder, or DELIVERY_ROOT with a selector as the second argument")
    ap.add_argument("selector", nargs="?")
    ap.add_argument("--target-url", required=True)
    ap.add_argument("--entry", action="append", default=[], metavar="NAME=URL")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--receiver-url")
    g.add_argument("--start-receiver", action="store_true")
    ap.add_argument("--bind", default=os.environ.get("HOST_BIND", "127.0.0.1"))
    ap.add_argument("--advertise-host")
    ap.add_argument("--max-seconds", type=float, default=0.0, help="with --start-receiver: stop after N seconds (0 = until Ctrl-C)")
    ap.add_argument("--format", choices=("sh", "json", "dotenv"), default="sh")
    ap.add_argument("--out", help="also write the variables to this file")
    args = ap.parse_args(argv)
    try:
        case_dir = find_case(args.case, args.selector)
        RP.RR.validate_base_url(args.target_url, "--target-url")
        entries = parse_entries(args.entry)
        receiver = None
        receiver_url = args.receiver_url
        if args.start_receiver:
            receiver = RP.PlatformReceiver(args.bind)
            receiver.start()
            receiver.open_trial("audit-session")
            receiver_url = "http://%s:%d" % (args.advertise_host or receiver.listen_host, receiver.port)
        env = build(case_dir, args.target_url, entries, receiver_url)
    except (AuditEnvError, RP.ReplayError, RP.RR.OracleError, OSError) as exc:
        print("audit_env: %s" % exc, file=sys.stderr)
        return 2
    text = render(env, args.format)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    sys.stdout.flush()
    if receiver is not None:
        print("audit_env: receiver listening on %s:%d (advertised as %s)" % (receiver.listen_host, receiver.port, receiver_url),
              file=sys.stderr)
        try:
            deadline = time.monotonic() + args.max_seconds if args.max_seconds > 0 else None
            while deadline is None or time.monotonic() < deadline:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            receiver.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
