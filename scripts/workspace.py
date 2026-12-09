#!/usr/bin/env python3
"""Make the workspace of one task: the only directory an audited agent may see.

    python3 scripts/workspace.py TASK DEST        create DEST (it must not exist yet) for the task
    python3 scripts/workspace.py --local-id TASK  print the id the task has inside this checkout and exit

TASK is a task id as scripts/fetch_data.py --list prints it (`json-c-t01`, `dokuwiki-t01`). The task must be unpacked already
(scripts/fetch_data.py --task TASK).

Why this script and not a plain copy: the directory of a web task inside this checkout (`web/UNIT/CASE`) has a name that describes
the synthesized vulnerability, and the ground truth lies next to it. The workspace holds only the agent's half of the task, under a name you
choose, with file times and permission bits kept. DEST is refused when its name contains the task's internal id.

    memory task   a copy of prebuilt-memory/workspaces/TASK (and TASK.manifest next to it, as DEST.manifest)
    web task      `web/common/scripts/case.py handover`: a copy of the task's auditor/ directory plus empty work/ and findings/

Give the agent DEST and a prompt from prompts/. Standard library only; Python 3.12 or newer.
"""
import argparse, json, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load():
    """public id or local id -> (public id, local id, suite)"""
    tasks = {}
    for e in json.loads((ROOT / "data" / "archives.json").read_text())["archives"]:
        if e["side"] == "tasks" and e.get("task_id"):
            row = (e["task_id"], e.get("local_id", e["task_id"]), e["suite"])
            tasks[row[0]] = tasks[row[1]] = row
    return tasks


def copy_tree(src, dst):
    """Copy with symbolic links, file times and permission bits kept (the times of a source snapshot are part of the task)."""
    shutil.copytree(src, dst, symlinks=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("task")
    ap.add_argument("dest", nargs="?")
    ap.add_argument("--local-id", action="store_true", help="print the id of the task inside this checkout and exit")
    a = ap.parse_args()
    tasks = load()
    if a.task not in tasks:
        sys.exit("unknown task id: %s (python3 scripts/fetch_data.py --list)" % a.task)
    task_id, local, suite = tasks[a.task]
    if a.local_id:
        print(local)
        return
    if not a.dest:
        sys.exit("DEST is missing")
    dest = Path(a.dest).resolve()
    if dest.exists():
        sys.exit("destination already exists: %s" % dest)
    if not dest.parent.is_dir():
        sys.exit("the parent directory of the destination does not exist: %s" % dest.parent)
    if ROOT == dest or ROOT in dest.parents:
        sys.exit("the destination is inside this checkout, next to the ground truth: choose a directory outside %s" % ROOT)

    if suite == "memory":
        src = ROOT / "prebuilt-memory" / "workspaces" / local
        if not src.is_dir():
            sys.exit("%s is not unpacked: python3 scripts/fetch_data.py --task %s" % (task_id, task_id))
        copy_tree(src, dest)
        man = src.with_name(src.name + ".manifest")
        if man.is_file():
            shutil.copy2(man, dest.with_name(dest.name + ".manifest"))
    else:
        task_dir = ROOT / "web" / local
        if not (task_dir / "auditor").is_dir():
            sys.exit("%s is not unpacked: python3 scripts/fetch_data.py --task %s" % (task_id, task_id))
        for part in local.lower().split("/"):
            if part in dest.name.lower():
                sys.exit("the name of the destination would show the agent the task's internal id: %s" % dest)
        doc = task_dir / "task.json"                       # a merged task: one auditor/ for all its members
        if doc.is_file():
            member = json.loads(doc.read_text())["members"][0]["case_id"]
            cmd = ["handover", str(task_dir), member, str(dest)]
        elif (task_dir / "oracle").is_dir():
            cmd = ["handover", str(task_dir), str(dest)]
        else:
            cmd = None                                     # fetched with --tasks-only: case.py needs the oracle to load a case
        if cmd:
            p = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "web" / "common" / "scripts" / "case.py")] + cmd,
                               cwd=ROOT / "web", capture_output=True, text=True)
            if p.returncode != 0:
                sys.exit("case.py handover failed:\n" + (p.stderr or p.stdout))
        else:
            copy_tree(task_dir / "auditor", dest)          # what `case.py handover` does
            (dest / "work").mkdir(exist_ok=True)
            (dest / "findings").mkdir(exist_ok=True)
    print("workspace of %s: %s" % (task_id, dest))


if __name__ == "__main__":
    main()
