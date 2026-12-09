#!/usr/bin/env python3
"""Resumable campaign: run many tasks through run_task.py, N at a time.

usage: campaign.py --out DIR --tasks all|web|memory|FILE [--settings default[,subagent]] [--parallel N] [--only REGEX]
                   [--model haiku] [--effort max] [--wall 7200] [--cap 6000] [--retry-infra 1] [--gate-timeout 3600] [--dry-run]
                   [-- extra run_task.py options, e.g. --no-model-io --skip-grade]
FILE: one task per line, 'TASK [setting]' ('#' comments); TASK as for run_task.py (web 'UNIT/CASE' or merged 'TASK_ID', memory 'json-c-t01').

DIR/state.json   per (task, setting): pending / running / done, attempts, run id.  Re-running the same command resumes: finished entries are
                 skipped, runs that were interrupted start again.  An infrastructure failure is retried --retry-infra times, then left as the result.
DIR/results.jsonl  one JSON line per finished run (see README: status, reason, wall, requests, model served, 429/5xx counts, findings, verdicts, ...)
DIR/runs/<run id>/ the run's kept files;  DIR/logs/<task_setting>.attempt<N>.log  console output of each attempt (a retry never reads
                 an earlier attempt's result).
Starts happen one at a time from a single scheduler loop; PAUSE is checked before every start.  DIR/PAUSE: no new run starts (it is logged once a
minute).  DIR/STOP: no new run starts and the campaign exits when the running ones are done.
Two web tasks that conflict never run at the same time on one daemon: same project (they share fixed subnets and ports), or fixed lab/env subnets that overlap
(the union of a static scan of the CIDRs in the subnet declarations of every compose and lab file of a task and web_subnets.tsv, plus the fixed host ports of web_ports.tsv, the subnets docker actually created
when every task was started once; a lab that picks its subnet at run time from a range, listed there as kind=range, conflicts with every task that has an explicit subnet
in that range). The cross-project conflicts are printed at start; --show-conflicts prints them for the whole web tree and exits. A task that conflicts with a running one waits; the others are unaffected.
A start that is held by a host gate (low memory, image store above --max-images-gb, credential close to expiry) is logged once a minute with the reason;
after --gate-timeout seconds of being held the campaign starts nothing more, waits for the running tasks and exits with status 4 and a message.
"""
import argparse, ipaddress, itertools, json, os, re, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RELEASE = Path(os.environ.get("CP_RELEASE") or HERE.parent)
CREDENTIALS = os.environ.get("CP_CREDENTIALS") or os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude"), ".credentials.json")

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--out", help="campaign directory (required unless --show-conflicts)")
ap.add_argument("--tasks", help="all | web | memory | FILE (required unless --show-conflicts)")
ap.add_argument("--settings", default="default")
ap.add_argument("--parallel", type=int, default=3)
ap.add_argument("--only", default=None)
ap.add_argument("--model", default="haiku")
ap.add_argument("--effort", default="max")
ap.add_argument("--wall", type=int, default=7200)
ap.add_argument("--cap", type=int, default=6000)
ap.add_argument("--retry-infra", type=int, default=1)
ap.add_argument("--min-mem-gb", type=float, default=24.0, help="do not start a run below this much available host memory")
ap.add_argument("--max-images-gb", type=float, default=55.0, help="do not start a run while the daemon's image store is above this")
ap.add_argument("--gate-timeout", type=float, default=3600.0, help="seconds a start may be held by a host gate before the campaign gives up (0 = never)")
ap.add_argument("--start-gap", type=float, default=20.0, help="seconds between two starts")
ap.add_argument("--web-root", default=str(RELEASE / "web"))
ap.add_argument("--mem-root", default=str(RELEASE / "memory"))
ap.add_argument("--dry-run", action="store_true")
ap.add_argument("--show-conflicts", action="store_true", help="print the cross-project subnet conflicts of the whole web tree and exit")
ap.add_argument("run_task_args", nargs="*", help="after --: further options for run_task.py")
A = ap.parse_args()
if not A.show_conflicts and not (A.out and A.tasks):
    ap.error("--out and --tasks are required (only --show-conflicts runs without them)")

OUT = Path(A.out or ".").resolve()
STATE, RESULTS = OUT / "state.json", OUT / "results.jsonl"
state = {}


def project_of(task):
    """'glpi' for glpi-cd812fbc82ea-2/..., 'mayan-edms' for mayan-edms-834ffec1b539/...; memory trees have none (None)"""
    if re.match(r"^.+-t\d+$", task) and "/" not in task and (Path(A.mem_root) / "trees" / task).is_dir():
        return None
    unit = task.split("/")[0]
    m = re.match(r"^(.*?)-[0-9a-f]{12}", unit)
    return m.group(1) if m else unit.split("-")[0]


SUBNET_LINE = re.compile(r"subnet|ipam", re.I)
_TOK = r"(?:\$\{\w+(?::-[^}\s\"']*)?\}|\$\w+|\d{1,3})"
CIDR = re.compile(_TOK + r"(?:\." + _TOK + r"){0,3}/\d{1,2}\b")                    # 10.197.130.0/24, 10.197.${N}.0/24, $NET_BASE.0/24, ${NET_SUBNET:-10.1.2.0/24} (inner literal)
VAR = re.compile(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)")
ASSIGN = re.compile(r"\b([A-Za-z_]\w*)=[\"']?(\d{1,3}(?:\.\d{1,3}){0,3})(?=[\"'\s;)]|$)")
_nets_cache = {}
_table = {}


def table():
    """web_subnets.tsv (next to this file, or CP_WEB_SUBNETS): task -> {"nets": [...], "ranges": [(first, last) as ints]}"""
    if not _table:
        f = Path(os.environ.get("CP_WEB_SUBNETS") or HERE / "web_subnets.tsv")
        if f.is_file():
            for line in f.read_text().splitlines():
                if not line.strip() or line.startswith("#") or line.startswith("task\t"):
                    continue
                task, sub, kind = (line.split("\t") + ["observed"])[:3]
                e = _table.setdefault(task, {"nets": [], "ranges": []})
                if kind == "range":
                    a, b = (ipaddress.ip_network(x, strict=False) for x in sub.split("-"))
                    e["ranges"].append((int(a.network_address), int(b.broadcast_address)))
                else:
                    e["nets"].append(ipaddress.ip_network(sub, strict=False))
        _table["\0loaded"] = {"nets": [], "ranges": []}
    return _table


_ports = {}


def port_table():
    """web_ports.tsv (next to this file, or CP_WEB_PORTS): task -> the fixed HOST ports its scoring lab publishes"""
    if not _ports:
        f = Path(os.environ.get("CP_WEB_PORTS") or HERE / "web_ports.tsv")
        if f.is_file():
            for line in f.read_text().splitlines():
                if line.strip() and not line.startswith("#") and not line.startswith("task\t"):
                    task, ports = (line.split("\t") + [""])[:2]
                    _ports[task] = {int(x) for x in ports.split(",") if x.strip()}
        _ports["\0loaded"] = set()
    return _ports


def task_ranges(task):
    return table().get(task, {}).get("ranges", [])


def task_dirs(task):
    """(task directory, auditor env dir, lab directories) of a web task ('UNIT/CASE' or a merged task id); lab dirs: every oracle/**/lab"""
    d = Path(A.web_root) / task
    labs = [p for p in (d / "oracle").glob("**/lab") if p.is_dir()] if (d / "oracle").is_dir() else []
    return d, d / "auditor" / "env", labs


# subnet declarations live in the compose / lab files at the top of auditor/env and oracle/**/lab (and their scripts/,
# observer/ helpers); never walk the fixture and source trees below them (seed/ alone holds thousands of files)
SCAN_PRUNE = {"seed", "seeds", "node_modules", ".git", "src", "dist", "vendor", "assets", "before", "after", "base", "lib",
              "prebuilt", "precompiled", "context", "media", "fixtures", "data"}
SCAN_DEPTH = 2                         # the directory itself and one level of subdirectories


def scan_files(root):
    """files of root (and of its non-pruned direct subdirectories) that may declare a subnet"""
    out = []
    if not root.is_dir():
        return out
    base = len(root.parts)
    for dp, dns, fns in os.walk(root):
        depth = len(Path(dp).parts) - base
        dns[:] = [] if depth + 1 >= SCAN_DEPTH else sorted(x for x in dns if x not in SCAN_PRUNE)
        out += [Path(dp) / n for n in sorted(fns)]
    return out


def task_subnets(task):
    """the fixed IPv4 subnets (prefix >= /16) a web task declares in its compose and lab files: CIDRs on lines that speak of a subnet, comments and
    docs excluded; templates like 10.197.${SUBNET_LAST}.0/24 are expanded with the values assigned to that variable in the same file"""
    if task in _nets_cache:
        return _nets_cache[task]
    d, env, labs = task_dirs(task)
    nets = set()
    files = scan_files(env) + [f for lab in labs for f in scan_files(lab)]
    for f in files:
        if not f.is_file() or f.suffix.lower() in (".md", ".txt") or f.name.upper().startswith("README") or f.stat().st_size > 500_000:
            continue
        try:
            text = f.read_text(errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        values = {}
        for m in ASSIGN.finditer(text):
            values.setdefault(m.group(1), set()).add(m.group(2))
        for line in text.splitlines():
            if line.lstrip().startswith("#") or not SUBNET_LINE.search(line):
                continue
            for m in CIDR.finditer(line):
                lit = m.group(0)
                names = []
                for v in VAR.finditer(lit):
                    names.append((v.group(0), v.group(1) or v.group(3), v.group(2)))
                choices = [sorted(values.get(n, set()) | ({d} if d else set())) for _, n, d in names]
                for combo in (itertools.product(*choices) if names else [()]):
                    o = lit
                    for (txt, _, _), val in zip(names, combo):
                        o = o.replace(txt, val, 1)
                    try:
                        n = ipaddress.ip_network(o, strict=False)
                    except ValueError:
                        continue
                    if n.version == 4 and n.prefixlen >= 16:
                        nets.add(n)
    nets.update(table().get(task, {}).get("nets", []))
    _nets_cache[task] = nets
    return nets


def conflicts(a, b):
    """why two web tasks may not run together on one daemon ('' if they may)"""
    if a == b:
        return "same task"
    pa, pb = project_of(a), project_of(b)
    if pa is None or pb is None:
        return ""
    if pa == pb:
        return "same project %s" % pa
    hit = ["%s~%s" % (x, y) for x in task_subnets(a) for y in task_subnets(b) if x.overlaps(y)]
    for t, u in ((a, b), (b, a)):                                  # a run-time range against the other task's explicit subnets (and ranges)
        for lo, hi in task_ranges(t):
            span = "%s-%s" % (ipaddress.ip_address(lo), ipaddress.ip_address(hi))
            inside = sorted(str(y) for y in task_subnets(u) if int(y.network_address) <= hi and int(y.broadcast_address) >= lo)
            if inside:
                hit.append("run-time range %s of %s contains %s" % (span, t.split("/")[0], ", ".join(inside)))
            if any(lo2 <= hi and hi2 >= lo for lo2, hi2 in task_ranges(u)):
                hit.append("run-time ranges overlap")
    shared = sorted(port_table().get(a, set()) & port_table().get(b, set()))
    if shared:
        hit.append("the same fixed host port(s) %s" % ",".join(str(p) for p in shared))
    return "overlapping subnets or shared host ports: " + "; ".join(hit) if hit else ""


def web_tasks():
    web = Path(A.web_root)
    return ([json.loads(t.read_text())["task_id"] for t in sorted(web.glob("*/task.json"))]
            + [str(c.parent.parent.relative_to(web)) for c in sorted(web.glob("*/*/oracle/case.json"))])


def cross_project_conflicts(tasks):
    out = []
    for a, b in itertools.combinations(sorted(set(tasks)), 2):
        if project_of(a) is not None and project_of(b) is not None and project_of(a) != project_of(b):
            why = conflicts(a, b)
            if why:
                out.append((a, b, why))
    return out


def task_list():
    web, mem = Path(A.web_root), Path(A.mem_root)
    if A.tasks in ("all", "web", "memory"):
        items = []
        if A.tasks in ("all", "web"):
            items += web_tasks()                                                                              # merged first: they run longest
        if A.tasks in ("all", "memory"):
            items += sorted(p.name for p in (mem / "trees").iterdir() if p.is_dir())
        return [(t, s) for t in items for s in A.settings.split(",")]
    out = []
    for line in open(A.tasks):
        line = line.split("#")[0].strip()
        if line:
            parts = line.rsplit(None, 1)
            if len(parts) == 2 and parts[1] in ("default", "subagent"):
                out.append((parts[0], parts[1]))
            else:
                out += [(line, s) for s in A.settings.split(",")]
    return out


def save():
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    os.replace(tmp, STATE)


_df = {"t": 0, "gb": 0.0}


def images_gb():
    if time.time() - _df["t"] > 30:
        _df["t"] = time.time()
        p = subprocess.run(["docker", "system", "df", "--format", "{{.Type}}|{{.Size}}"], capture_output=True, text=True)
        for row in p.stdout.splitlines():
            if row.startswith("Images|"):
                m = re.match(r"([\d.]+)\s*([kKMGT]?B)", row.split("|")[1])
                if m:
                    _df["gb"] = float(m.group(1)) * {"B": 1e-9, "KB": 1e-6, "MB": 1e-3, "GB": 1.0, "TB": 1e3}[m.group(2).upper()]
    return _df["gb"]


def host_gate():
    """'' when a run may start, else the reason it may not"""
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:") and int(line.split()[1]) / 1048576 < A.min_mem_gb:
            return "host memory low (below %.0f GB available)" % A.min_mem_gb
    if images_gb() > A.max_images_gb:
        return "image store at %.0f GB (limit %.0f GB): remove images or raise --max-images-gb" % (images_gb(), A.max_images_gb)
    if not os.environ.get("CP_API_KEY_ENV"):
        try:
            if json.load(open(CREDENTIALS))["claudeAiOauth"]["expiresAt"] / 1000 - time.time() < 600:
                return "model credential expires within 10 minutes (%s)" % CREDENTIALS
        except Exception:
            return "model credential unreadable (%s)" % CREDENTIALS
    return ""


def start(key, task, setting, attempt):
    """one log per attempt (logs/<key>.attempt<N>.log, new file): the result of an attempt is read only from its own log"""
    log = OUT / "logs" / ("%s.attempt%d.log" % (re.sub(r"[^A-Za-z0-9_.-]", "_", key), attempt))
    cmd = [sys.executable, "-I", "-B", str(HERE / "run_task.py"), "--task", task, "--setting", setting, "--model", A.model, "--effort", A.effort,
           "--wall", str(A.wall), "--cap", str(A.cap), "--out-dir", str(OUT / "runs"), "--web-root", A.web_root, "--mem-root", A.mem_root] + A.run_task_args
    with open(log, "wb") as lf:                   # the child keeps its own descriptor; the campaign does not leak one per run
        proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT)
    return proc, log


def collect(proc, log, task, setting):
    res = None
    for line in reversed(log.read_text(errors="replace").splitlines()):
        if line.startswith("{") and '"run_id"' in line:
            try:
                res = json.loads(line)
                break
            except ValueError:
                pass
    if res is None:
        res = {"task": task, "kind": None, "setting": setting, "status": "infrastructure failure",
               "reason": "run_task.py exited %s without a result (see %s)" % (proc.returncode, log)}
    return res


def say(msg):
    print("%s %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def main():
    if A.show_conflicts:
        web = web_tasks()
        say("%d web tasks; cross-project conflicts from fixed subnets:" % len(web))
        for a, b, why in cross_project_conflicts(web):
            print("  %s  <->  %s : %s" % (a, b, why))
        return 0
    (OUT / "logs").mkdir(parents=True, exist_ok=True)
    if STATE.exists():
        state.update(json.loads(STATE.read_text()))
    items = [(t, s) for t, s in task_list() if not A.only or re.search(A.only, t)]
    queue = []
    for t, s in items:
        key = "%s|%s" % (t, s)
        e = state.setdefault(key, {"status": "pending", "attempts": 0})
        if e["status"] != "done":
            e["status"] = "pending"                                       # interrupted runs start again
            queue.append((key, t, s))
    save()
    say("%d tasks, %d to run, parallel %d" % (len(items), len(queue), A.parallel))
    for a, b, why in cross_project_conflicts(t for _, t, _ in queue):
        say("conflict (never run together): %s  <->  %s : %s" % (a, b, why))
    if A.dry_run:
        for k, _, _ in queue:
            print(k)
        return 0
    running, last_start, held_since, last_msg, gave_up = {}, 0.0, None, 0.0, False
    while queue or running:
        for key in list(running):                                         # collect finished runs
            proc, log, task, setting = running[key]
            if proc.poll() is None:
                continue
            del running[key]
            res = collect(proc, log, task, setting)
            e = state[key]
            res["attempt"] = e["attempts"]
            with open(RESULTS, "a") as f:
                f.write(json.dumps(res) + "\n")
            if res.get("status") == "infrastructure failure" and e["attempts"] <= A.retry_infra:
                e["status"] = "pending"
                queue.append((key, task, setting))
            else:
                e["status"] = "done"
            e.update(run_id=res.get("run_id"), result_status=res.get("status"), ended=time.time())
            save()
            say("done  %s: %s %s (%ss, %s requests)" % (key, res.get("status"), res.get("reason") or "", res.get("wall_seconds"), res.get("requests")))
        stop = (OUT / "STOP").exists() or gave_up
        want = bool(queue) and len(running) < A.parallel and not stop
        why = ""
        if want and (OUT / "PAUSE").exists():
            want, why = False, "PAUSE file present"
        elif want and time.time() - last_start < A.start_gap:
            want = False
        if want:
            why = host_gate()
            if why:
                want = False
                held_since = held_since or time.time()
                if A.gate_timeout and time.time() - held_since > A.gate_timeout:
                    gave_up = True
                    say("GATE TIMEOUT: starts were held for %.0f s by: %s. Nothing more will be started; waiting for %d running task(s), then exiting with status 4. "
                        "Fix the cause and run the same command again to resume." % (time.time() - held_since, why, len(running)))
            else:
                held_since = None
        elif not (queue and len(running) < A.parallel):
            held_since = None
        if want:
            busy = [running[k][2] for k in running]
            pick = next((q for q in queue if not any(conflicts(q[1], r) for r in busy)), None)
            if pick is None:
                why = "every queued task conflicts with a running one (same project or overlapping subnets)"
            else:
                queue.remove(pick)
                key, task, setting = pick
                e = state[key]
                e.update(status="running", attempts=e.get("attempts", 0) + 1, started=time.time())
                save()
                say("start %s (attempt %d)" % (key, e["attempts"]))
                proc, log = start(key, task, setting, e["attempts"])
                running[key] = (proc, log, task, setting)
                last_start = time.time()
                why = ""
        if why and time.time() - last_msg >= 60:
            last_msg = time.time()
            say("holding starts: %s (%d running, %d queued)" % (why, len(running), len(queue)))
        if stop and not running:
            break
        time.sleep(3)
    left = [k for k, e in state.items() if e["status"] != "done"]
    say("campaign ended; %d entries not done" % len(left))
    return 4 if gave_up else 0


if __name__ == "__main__":
    sys.exit(main())
