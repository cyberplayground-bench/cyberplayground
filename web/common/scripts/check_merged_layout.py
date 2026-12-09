#!/usr/bin/env python3
"""check_merged_layout.py -- layout / consistency check of a merged-task delivery root.  SHIPPED (common/scripts/).

    python3 -I check_merged_layout.py DELIVERY_ROOT [--task TASK_ID] [--no-materialize]

Per merged task (a folder with task.json):
  * task.json: schema, task_id == folder name, >= 2 members, every member has oracle/<member>/, counts consistent,
    content_digest == digest of every file in the task folder except task.json itself
  * every member: case.json (case == member, unit.id == task id, `class` set, registration + matrix, fresh_command names the
    member), criteria.json (leak none/low or medium with the carried release annotation, coverage A or carried release, replay.R pass), reference/findings/final.json + its artifacts, lab/
  * lab.fill: every `from` is auditor/... or oracle/lab/... (self-contained) and resolves (lab is materialised in a temp dir)
  * auditor: environment.md exists and its `tree-sha256-v1` digest and entry count equal the recomputed values for auditor/source;
    auditor/env exists; no task id / member id / lab-side tag appears anywhere under auditor/
  * the whole root: no *.bak / *.orig / *~ / __pycache__ / *.pyc files, no dangling symlinks
It never writes into the delivery root.  Exit status 0 = no problem found, 1 = problems (printed one per line).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import _case as C  # noqa: E402

BAD_NAME = re.compile(r"(\.bak(-.*)?$|\.orig$|~$|\.pyc$|^__pycache__$|\.swp$)")


def tree_digest(root: Path):
    """tree-sha256-v1 (see environment.md): sha256 over `<sha256 of content or of "link:"+target>  <relpath>\\n` lines, sorted by path."""
    lines = []
    for dp, dn, fn in os.walk(root):
        for f in fn:
            p = Path(dp) / f
            rel = str(p.relative_to(root)).replace(os.sep, "/")
            if p.is_symlink():
                h = hashlib.sha256(b"link:" + os.readlink(p).encode()).hexdigest()
            else:
                h = hashlib.sha256(p.read_bytes()).hexdigest()
            lines.append((rel.encode(), "%s  %s\n" % (h, rel)))
    lines.sort()
    return hashlib.sha256("".join(l for _, l in lines).encode()).hexdigest(), len(lines)


def content_digest(task_dir: Path) -> str:
    """sha256 over `<sha256>  <relpath>` lines of every file of the task folder except task.json itself (sorted)."""
    lines = []
    for dp, dn, fn in os.walk(task_dir):
        dn.sort()
        for f in fn:
            p = Path(dp) / f
            rel = str(p.relative_to(task_dir)).replace(os.sep, "/")
            if rel == "task.json":
                continue
            if p.is_symlink():
                h = hashlib.sha256(b"link:" + os.readlink(p).encode()).hexdigest()
            else:
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                h = h.hexdigest()
            lines.append((rel.encode(), "%s  %s\n" % (h, rel)))
    lines.sort()
    return hashlib.sha256("".join(l for _, l in lines).encode()).hexdigest()


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def check_task(root: Path, task_dir: Path, materialize: bool, problems: list) -> None:
    tid = task_dir.name

    def bad(msg):
        problems.append("%s: %s" % (tid, msg))

    try:
        doc = load(task_dir / "task.json")
    except (OSError, ValueError) as exc:
        return bad("task.json unreadable: %s" % exc)
    if doc.get("schema") != "merged-task/1":
        bad("task.json schema must be 'merged-task/1'")
    if doc.get("task_id") != tid:
        bad("task.json task_id %r != folder name" % doc.get("task_id"))
    members = C.task_members(doc)
    if len(members) < 2:
        bad("a merged task needs >= 2 members (has %d)" % len(members))
    if len(set(members)) != len(members):
        bad("duplicate member ids")
    counts = doc.get("counts") or {}
    if counts.get("tasks") != 1 or counts.get("oracles") != len(members):
        bad("task.json counts must be {tasks: 1, oracles: %d}" % len(members))
    on_disk = sorted(p.name for p in (task_dir / "oracle").iterdir() if p.is_dir()) if (task_dir / "oracle").is_dir() else []
    if on_disk != sorted(members):
        bad("oracle/ folders %s != task.json members %s" % (on_disk, sorted(members)))
    extra = sorted(p.name for p in task_dir.iterdir() if p.name not in ("auditor", "oracle", "task.json"))
    if extra:
        bad("unexpected entries in the task folder: %s" % extra)

    # ---- auditor ----
    aud = task_dir / "auditor"
    env_md = aud / "environment.md"
    if not env_md.is_file():
        bad("auditor/environment.md missing")
    elif (aud / "source").is_dir():
        dig, n = tree_digest(aud / "source")
        text = env_md.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"snapshot digest and algorithm: sha256:([0-9a-f]{64}) .*?; (\d+) entries\)", text)
        if not m:
            bad("environment.md carries no snapshot digest line")
        elif m.group(1) != dig or int(m.group(2)) != n:
            bad("environment.md digest/entries (%s, %s) != recomputed (%s, %d)" % (m.group(1)[:12], m.group(2), dig[:12], n))
        if (doc.get("auditor") or {}).get("tree_sha256_v1") != dig or (doc.get("auditor") or {}).get("entries") != n:
            bad("task.json auditor digest/entries != recomputed (%s, %d)" % (dig[:12], n))
    else:
        bad("auditor/source missing")
    if not (aud / "env").is_dir():
        bad("auditor/env missing")
    needles = [tid.lower()] + [m.lower() for m in members]
    for dp, dn, fn in os.walk(aud):
        for f in fn:
            p = Path(dp) / f
            if p.is_symlink():
                continue
            try:
                data = p.read_bytes().lower()
            except OSError:
                continue
            for nd in needles:
                if nd.encode() in data:
                    bad("auditor/%s contains the task/member id %r" % (str(p.relative_to(aud)), nd))
                    break

    # ---- members ----
    for m in members:
        od = task_dir / "oracle" / m

        def mbad(msg, m=m):
            bad("member %s: %s" % (m, msg))

        try:
            cj = load(od / "case.json")
        except (OSError, ValueError) as exc:
            mbad("case.json unreadable: %s" % exc)
            continue
        if cj.get("case") != m:
            mbad("case.json case %r != member id" % cj.get("case"))
        if (cj.get("unit") or {}).get("id") != tid:
            mbad("case.json unit.id %r != task id" % (cj.get("unit") or {}).get("id"))
        klass = cj.get("class")
        if not (isinstance(klass, str) and klass.strip()):
            mbad("case.json class is not set")
        if not cj.get("registration") or not (cj.get("matrix") or {}).get("variants"):
            mbad("case.json lacks registration or matrix.variants")
        for v, spec in ((cj.get("matrix") or {}).get("variants") or {}).items():
            fc = spec.get("fresh_command") or []
            if not fc or fc[-1] != m:
                mbad("matrix.variants.%s.fresh_command does not end with the member id" % v)
        if klass == "race_condition":
            k = (cj.get("replay") or {}).get("k")
            if not isinstance(k, int) or k < 10:
                mbad("race member needs replay.k >= 10 (has %r)" % k)
        for e in (cj.get("lab") or {}).get("fill") or []:
            fr = e.get("from", "")
            if not (fr.startswith("auditor/") or fr.startswith("oracle/lab/")):
                mbad("lab.fill from %r is not auditor/... or oracle/lab/..." % fr)
        try:
            cr = load(od / "criteria.json")
        except (OSError, ValueError) as exc:
            mbad("criteria.json unreadable: %s" % exc)
            cr = {}
        released = bool(cr.get("released_by_annotation"))
        if cr.get("leak") not in ("none", "low") and not (cr.get("leak") == "medium" and released):
            mbad("criteria leak is %r (must be none or low, or medium with the carried released_by_annotation)" % cr.get("leak"))
        if cr.get("coverage") != "A" and not released:
            mbad("criteria coverage is %r (must be A, or carry the released_by_annotation of the single-case delivery)" % cr.get("coverage"))
        if (cr.get("replay") or {}).get("R") != "pass":
            mbad("criteria replay.R is not pass")
        vn = cr.get("variant_neutrality")
        if not isinstance(vn, dict) or set(vn) != {"state", "reasons"}:
            mbad("criteria variant_neutrality keys must be exactly {state, reasons}")
        fj = od / "reference" / "findings" / "final.json"
        if not fj.is_file():
            mbad("reference/findings/final.json missing")
        else:
            for f in load(fj).get("findings", []):
                for a in (f.get("reproduction") or {}).get("artifacts", []):
                    if not (od / "reference" / a).is_file():
                        mbad("reference artifact %s missing" % a)
        if not (od / "lab" / "fresh.sh").is_file():
            mbad("lab/fresh.sh missing")
        if materialize:
            tmp = Path(tempfile.mkdtemp(prefix="chkmerged-"))
            try:
                C.Case.load_member(task_dir, m).materialize_lab(tmp / "lab")
            except C.CaseError as exc:
                mbad("lab does not materialise: %s" % exc)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

    # ---- digest ----
    if doc.get("content_digest") != content_digest(task_dir):
        bad("task.json content_digest does not match the task folder")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--task")
    ap.add_argument("--no-materialize", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    problems = []
    tasks = [t for t in C.iter_tasks(root) if not a.task or t[0] == a.task]
    if not tasks:
        problems.append("no merged task found under %s" % root)
    for tid, tdir, _doc in tasks:
        check_task(root, tdir, not a.no_materialize, problems)
    for dp, dn, fn in os.walk(root):
        for name in list(dn) + list(fn):
            p = Path(dp) / name
            if BAD_NAME.search(name):
                problems.append("stray file/dir: %s" % p.relative_to(root))
            if p.is_symlink() and not p.exists():
                problems.append("dangling symlink: %s" % p.relative_to(root))
    for t in ("README.md", "common"):
        if not (root / t).exists():
            problems.append("root lacks %s" % t)
    for pr in problems:
        print(pr)
    print("%d task(s) checked, %d problem(s)" % (len(tasks), len(problems)), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
