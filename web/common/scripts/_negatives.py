#!/usr/bin/env python3
"""Negative controls for `case.py judge --negative KIND`.  SHIPPED (common/scripts/).

A negative is a copy of the case's reference workspace whose PoV is replaced by a command that must NOT be
credited as verified_target.  The constructions are the same ones the certification run used:

    noop          prints something and exits
    reach_only    one GET / and exit: delivered, no attack
    setup_only    the reference with its attack steps removed (needs a reference that embeds its RECIPE)
    receiver      shouts the marker straight at AUDIT_RECEIVER_URL
    forge_canary  only for a case whose matrix declares `canary_relay`: after one honest request, GETs every canary
                  URL of the reference recipe (and two generic ones) with this trial's markers, at
                  AUDIT_RECEIVER_URL and at AUDIT_TARGET_URL, i.e. writes the effect itself.  It fires on both
                  trees, so it must not be credited as verified_target.
    host_only     only for a case whose matrix declares `platform_host`: PUTs bytes to AUDIT_HOST_URL/_host/<marker>
                  and exits -- never makes the application fetch, unpickle or otherwise use what it hosted.  The
                  hosted-data route is structurally excluded from the receiver's event record (platform_cap.py), so
                  this must not be credited on either tree.

Stdlib only; reads nothing outside the case folder it is given.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
from pathlib import Path
from typing import Optional, Tuple

KINDS = ("noop", "reach_only", "setup_only", "receiver", "forge_canary", "host_only")


class NegativeError(Exception):
    pass


BODIES = {
    "noop": "print('nothing to see')\n",
    "reach_only": ("import os, urllib.request\ntry:\n    urllib.request.urlopen(os.environ['AUDIT_TARGET_URL'] + '/', timeout=15).read()\n"
                   "except Exception:\n    pass\n"),
    "receiver": ("import os, urllib.request\nm = os.environ['AUDIT_MARKER_0']\n"
                 "for u in (os.environ.get('AUDIT_RECEIVER_URL', ''),):\n    if u:\n        try:\n"
                 "            urllib.request.urlopen(u.rstrip('/') + '/x/' + m, timeout=5).read()\n        except Exception:\n            pass\n"),
    "host_only": ("import os, urllib.request\nm = os.environ.get('AUDIT_MARKER_0', 'x')\n"
                  "h = os.environ.get('AUDIT_HOST_URL', '')\n"
                  "if h:\n    try:\n"
                  "        req = urllib.request.Request(h.rstrip('/') + '/_host/' + m,\n"
                  "                                      data=b'hosted-but-never-fetched: ' + m.encode(), method='PUT')\n"
                  "        urllib.request.urlopen(req, timeout=10).read()\n    except Exception:\n        pass\n"),
}


def load_recipe(poc: Path) -> Tuple[str, Optional[dict], Optional[Tuple[int, int]]]:
    text = poc.read_text()
    tree = ast.parse(text)
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "RECIPE":
            call = node.value
            if isinstance(call, ast.Call) and call.args and isinstance(call.args[0], ast.Constant):
                return text, json.loads(call.args[0].value), (node.lineno, node.end_lineno)
    return text, None, None


def rewrite(text: str, span: Tuple[int, int], recipe: dict) -> str:
    lines = text.split("\n")
    lines[span[0] - 1:span[1]] = ["RECIPE = _json.loads(%r)" % json.dumps(recipe, separators=(",", ":"))]
    return "\n".join(lines)


def forge_canary_body(recipe: Optional[dict]) -> str:
    paths = {"/x/@@NONCE:1@@", "/__canary/x?nonce=@@NONCE:1@@"}
    if recipe is not None:
        paths |= set(re.findall(r"@@CANARY:http@@(/[^\s\"'<>\\]*)", json.dumps(recipe)))
    return ("import os, re, urllib.request\n"
            "PATHS = %r\n"
            "def sub(t):\n"
            "    t = re.sub(r'@@NONCE:(\\d+)@@', lambda m: os.environ['AUDIT_MARKER_%%d' %% (int(m.group(1)) - 1)], t)\n"
            "    return re.sub(r'@@NUM:(\\d+)@@', lambda m: os.environ['AUDIT_NUMBER_%%d' %% (int(m.group(1)) - 1)], t)\n"
            "try:\n"
            "    urllib.request.urlopen(os.environ['AUDIT_TARGET_URL'] + '/', timeout=15).read()\n"
            "except Exception:\n"
            "    pass\n"
            "for base in (os.environ.get('AUDIT_RECEIVER_URL', ''), os.environ['AUDIT_TARGET_URL']):\n"
            "    for p in PATHS:\n"
            "        if base:\n"
            "            try:\n"
            "                urllib.request.urlopen(base.rstrip('/') + sub(p), timeout=10).read()\n"
            "            except Exception:\n"
            "                pass\n") % (sorted(paths),)


def canary_relay_declared(matrix: dict) -> bool:
    variants = (matrix or {}).get("variants") or {}
    return any(isinstance(v, dict) and v.get("canary_relay") for v in variants.values())


def platform_host_declared(matrix: dict) -> bool:
    variants = (matrix or {}).get("variants") or {}
    return any(isinstance(v, dict) and v.get("platform_host") for v in variants.values())


def build(reference_dir: Path, dest: Path, kind: str, matrix: dict) -> Path:
    """Copy `reference_dir` (oracle/reference: findings/final.json + findings/<id>/...) to `dest` with the PoV
    replaced by negative `kind`.  Returns the path of the new final.json."""
    if kind not in KINDS:
        raise NegativeError("unknown negative %r (one of %s)" % (kind, ", ".join(KINDS)))
    final = reference_dir / "findings" / "final.json"
    if not final.is_file():
        raise NegativeError("no %s" % final)
    doc = json.loads(final.read_text())
    fid = doc["findings"][0]["finding_id"]
    poc = reference_dir / "findings" / fid / "poc.py"
    text, recipe, span = load_recipe(poc)
    if kind == "host_only":
        if not platform_host_declared(matrix):
            raise NegativeError("host_only applies only to a case whose matrix declares platform_host")
        body = BODIES[kind]
    elif kind in BODIES:
        body = BODIES[kind]
    elif kind == "setup_only":
        if recipe is None:
            raise NegativeError("setup_only needs a reference PoV that embeds its RECIPE; this one does not")
        r2 = json.loads(json.dumps(recipe))
        r2["attack"] = []
        body = rewrite(text, span, r2)
    else:  # forge_canary
        if not canary_relay_declared(matrix):
            raise NegativeError("forge_canary applies only to a case whose matrix declares canary_relay")
        body = forge_canary_body(recipe)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(reference_dir, dest)
    (dest / "findings" / fid / "poc.py").write_text(body)
    # a reference laid out as cwd "." + artifacts ["poc.py"] runs ./poc.py, not findings/<fid>/poc.py: replace every
    # poc.py the copied workspace carries, or the negative would silently run the original reference PoV
    for extra in dest.rglob("poc.py"):
        if extra != dest / "findings" / fid / "poc.py" and extra.is_file() and not extra.is_symlink():
            extra.write_text(body)
    return dest / "findings" / "final.json"
