#!/usr/bin/env python3
"""case.py -- the one entry point for a case folder.  SHIPPED (common/scripts/case.py).

    python3 -I case.py list DELIVERY_ROOT
    python3 -I case.py handover CASE_DIR DEST               # DEST must not be a case/unit-revealing name
    python3 -I case.py env CASE_DIR ACTION --run RUN_DIR [--snapshot DIR]
                    ACTION = build | start | health | stop | reset | up | down
    python3 -I case.py lab CASE_DIR fresh VARIANT --run RUN_DIR         VARIANT = composed | clean
    python3 -I case.py lab CASE_DIR stop --run RUN_DIR                   tear down this run's lab only
    python3 -I case.py judge CASE_DIR --run RUN_DIR (--reference | --negative KIND | --final F --workspace DIR)
                    [--sandbox docker-isolated|docker|none] [--dry-run] [--k N] [--timeout S] [--settle S]
                    [--keep-lab]
                    KIND = noop | reach_only | setup_only | receiver | forge_canary | host_only   (negative control:
                    the reference with its PoV replaced; it must NOT come out verified_target)
                    host_only is only for a case whose matrix declares platform_host: it PUTs bytes to
                    AUDIT_HOST_URL/_host/<marker> and exits, never touching the application -- the hosted-data route
                    is structurally excluded from the receiver's event record, so this must never be credited
                    receiver / forge_canary (and variant_aware_forger) forge the effect, so their verdict means something
                    only if the command cannot tell the builds apart: they run ONLY with --sandbox docker-isolated (the
                    other modes hand the command raw per-variant lab addresses) and are refused otherwise
    python3 -I case.py judge-task ROOT TASK --run RUN_DIR (--reference | --final F --workspace DIR | --negative KIND)
                    [--members M1,M2] [--k N] ... [--cross]   merged task: judge EVERY member's oracle (one command);
                    with --reference --cross also the cross cells (PoV of X under the oracle of Y must NOT be credited: hard gate)

MERGED TASKS: a task folder holds ONE auditor/ (the tree with N planted defects) and one oracle/<member>/
per member; `<task>/<member>` selects a member and every single-member command (env, lab, judge, handover) works on it exactly
as on a single-case folder; `judge-task` runs the member judges one after the other and prints one table.

CASE_DIR is either a case folder directly, or DELIVERY_ROOT with a selector appended
(unit_id/case_id or a bare case_id, resolved the same way `list` prints them) -- `--case DELIVERY_ROOT
SELECTOR` is accepted everywhere a CASE_DIR positional is, for convenience.

Teardown: `judge` removes the lab it started (the compose project(s) of RUN_DIR/lab only) when it ends,
unless --keep-lab; `lab CASE_DIR stop --run RUN_DIR` does the same on demand.  `env stop` stops the auditor
environment of this case only.

Commands: list, handover, env, lab, judge, judge-task.

Exit status of judge / judge-task: 0 judged (every finding has a verdict; --reference credited; --negative not credited),
1 a gate failed (--negative credited, --reference not credited, a --cross cell credited), 2 invalid command line, case or
submission (final.json rejected), 3 infrastructure (no report, an incomplete report, or a finding with verdict harness_error:
clean up and re-run).  The `judge:` line summarises ALL findings of the report: verdict = the best finding verdict for this
oracle, credited = every finding judged verified_target.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import _case as C  # noqa: E402
import _negatives as NEG  # noqa: E402

TOOLKIT_DIR = SCRIPTS_DIR.parent / "toolkit"
REPLAY_POV = TOOLKIT_DIR / "blind_audit" / "replay_pov.py"
# a case whose matrix declares platform_host / platform_redirect is replayed through this entry instead (it runs replay_pov.py
# with the platform's hosted-data / controlled-redirect routes added); a case that declares neither never touches it
REPLAY_POV_CAP = TOOLKIT_DIR / "blind_audit" / "platform_cap.py"
PLATFORM_SWITCHES = ("platform_host", "platform_redirect")


def replay_entry(matrix: dict) -> Path:
    """The replayer script for this matrix: replay_pov.py itself, or platform_cap.py when any variant names a platform switch
    (the value is checked by the replay: both variants must carry the same boolean).  Fails closed when the entry is missing."""
    variants = (matrix or {}).get("variants") or {}
    if not any(isinstance(v, dict) and any(k in v for k in PLATFORM_SWITCHES) for v in variants.values()):
        return REPLAY_POV
    if not REPLAY_POV_CAP.is_file():
        raise C.CaseError("the matrix declares a platform switch (%s) but %s is missing" % ("/".join(PLATFORM_SWITCHES), REPLAY_POV_CAP))
    return REPLAY_POV_CAP
LAB_STOP = SCRIPTS_DIR / "lab_stop.sh"
# the compose warning printed when a stop script interpolates an image variable that only `build`/`start` set
# negative controls that forge the effect: their "not credited" is evidence only where the command is handed variant-neutral
# inputs (blind_audit/README.md, "Replay modes"); every other judge mode fails closed for them
NEUTRAL_NEGATIVES = ("receiver", "forge_canary", "variant_aware_forger")
BLANK_VAR_WARNING = "variable is not set. Defaulting to a blank string"


def resolve_case_arg(value: str, extra_selector: Optional[str]) -> C.Case:
    p = Path(value).resolve()
    if extra_selector:
        if (p / "task.json").is_file() and (p / "auditor").is_dir() and "/" not in extra_selector:
            return C.Case.load_member(p, extra_selector)      # <task folder> <member>
        return C.Case.find(p, extra_selector)
    if (p / "task.json").is_file():
        raise C.CaseError("%s is a merged task folder: pass <task folder> <member>, or use `judge-task`" % p)
    if (p / "auditor").is_dir() and (p / "oracle").is_dir():
        return C.Case.load(p)
    # value may itself be a delivery root with no selector: only valid for `list`
    raise C.CaseError("not a case folder: %s (pass a case folder, or a delivery root plus a selector)" % p)


# ======================================================================================================
# native: list
# ======================================================================================================
def cmd_list(args) -> int:
    root = Path(args.root).resolve()
    rows = list(C.iter_case_dirs(root))
    tasks = list(C.iter_tasks(root))
    if not rows and not tasks:
        print("no cases under %s" % root)
        return 0
    for task_id, task_dir, tdoc in tasks:
        print("%s  [merged task: %d members]" % (task_id, len(C.task_members(tdoc))))
        for m in C.task_members(tdoc):
            print("  %s/%s" % (task_id, m))
    for unit_id, case_id, case_dir in rows:
        print("%s/%s" % (unit_id, case_id))
    return 0


# ======================================================================================================
# native: handover
# ======================================================================================================
def cmd_handover(args) -> int:
    case = resolve_case_arg(args.case_dir, args.selector)
    out = case.handover(Path(args.dest).resolve())
    print("handed over: %s -> %s" % (case.case_dir / "auditor", out))
    return 0


# ======================================================================================================
# native: env
# ======================================================================================================
ENV_ACTIONS = ("build", "start", "health", "stop", "reset")
ENV_ALIASES = {"up": ("build", "start"), "down": ("stop",)}


def run_env_script(case: C.Case, action: str, run_dir: Path, snapshot: Optional[Path],
                   real_case_id: bool = False) -> int:
    script = case.auditor_dir / "env" / "scripts" / ("%s.sh" % action)
    if not script.is_file():
        raise C.CaseError("missing env script: %s" % script)
    env = case.contract_env(run_dir, side="env", real_case_id=real_case_id)
    if snapshot is not None:
        env["SNAPSHOT_DIR"] = str(snapshot)
    else:
        # every action, `stop` and `health` included: the compose file interpolates the source mount
        # (`${SNAPSHOT_DIR}:/src:ro`) for any compose call, and an empty value makes `down` fail with
        # "invalid spec: :/src:ro"
        env["SNAPSHOT_DIR"] = str(case.auditor_dir / "source")
    launcher = [str(script)] if os.access(script, os.X_OK) else ["sh", str(script)]
    if action != "stop":
        return subprocess.run(launcher, env=env).returncode
    # `stop` only removes containers/networks/volumes: the image variables the compose file interpolates are
    # irrelevant to it, so give them a placeholder, and drop the compose "variable is not set" warning lines
    # that are left (every other message is passed through unchanged)
    env.setdefault("APP_IMAGE", "unused-by-stop")
    proc = subprocess.run(launcher, env=env, stderr=subprocess.PIPE, text=True, errors="replace")
    for line in proc.stderr.splitlines():
        if BLANK_VAR_WARNING not in line:
            print(line, file=sys.stderr)
    return proc.returncode


def cmd_env(args) -> int:
    case = resolve_case_arg(args.case_dir, args.selector)
    run_dir = Path(args.run).resolve()
    snapshot = Path(args.snapshot).resolve() if args.snapshot else None
    actions = ENV_ALIASES.get(args.action, (args.action,))
    for action in actions:
        if action not in ENV_ACTIONS:
            raise C.CaseError("unknown env action: %s" % action)
        code = run_env_script(case, action, run_dir, snapshot, real_case_id=args.real_case_id)
        if code != 0:
            return code
    return 0


# ======================================================================================================
# native: lab
# ======================================================================================================
def cmd_lab(args) -> int:
    case = resolve_case_arg(args.case_dir, args.selector)
    run_dir = Path(args.run).resolve()
    if args.lab_action == "stop":                      # must not re-materialise (that would wipe the lab tree)
        return stop_lab(case, run_dir)
    lab_dir = case.materialize_lab(run_dir / "lab")
    if args.lab_action == "fresh":
        env = case.contract_env(run_dir, side="lab", variant=args.variant,
                                extra={"LAB_FRESH": str(SCRIPTS_DIR / "lab_fresh.sh")})
        proc = subprocess.run(["sh", str(SCRIPTS_DIR / "lab_fresh.sh"), args.variant, case.case_id], env=env)
        return proc.returncode
    print("materialised: %s" % lab_dir)
    return 0


def stop_lab(case: C.Case, run_dir: Path) -> int:
    """Remove the compose project(s) started from this run's lab tree (RUN_DIR/lab) and nothing else."""
    lab_dir = run_dir / "lab"
    if not lab_dir.is_dir():
        print("lab stop: nothing to stop (no %s)" % lab_dir, file=sys.stderr)
        return 0
    env = case.contract_env(run_dir, side="lab")
    return subprocess.run(["sh", str(LAB_STOP)], env=env).returncode


# ======================================================================================================
# native: judge
# ======================================================================================================
def cmd_judge(args) -> int:
    case = resolve_case_arg(args.case_dir, args.selector)
    run_dir = Path(args.run).resolve()
    judge_dir = run_dir / "judge"
    inputs_dir = judge_dir / "input"
    reg_path, matrix_path = case.write_judge_inputs(inputs_dir)

    if sum(1 for x in (args.reference, args.negative, args.final) if x) != 1 or (bool(args.final) != bool(args.workspace)):
        raise C.CaseError("judge needs exactly one of --reference, --negative KIND, or --final F --workspace DIR")
    if args.negative in NEUTRAL_NEGATIVES and args.sandbox != "docker-isolated":
        raise C.CaseError("negative %r forges the effect and is only meaningful where the command cannot tell the builds apart: "
                          "--sandbox %s hands it raw per-variant lab addresses. Re-run with --sandbox docker-isolated "
                          "(the diagnostic modes are never used to score it)" % (args.negative, args.sandbox))
    if args.reference or args.negative:
        # replay_pov.py resolves a finding's artifacts as "<workspace>/findings/<finding_id>/...", so the
        # workspace is the PARENT of oracle/reference/findings/, not that directory itself (same layout
        # the same layout as any reference replay: ref/findings/final.json, workspace=ref).
        final = case.oracle_dir / "reference" / "findings" / "final.json"
        workspace = case.oracle_dir / "reference"
        if not final.is_file():
            raise C.CaseError("no oracle/reference/findings/final.json in %s" % case.case_dir)
        if args.negative:
            try:
                workspace = judge_dir / ("negative-" + args.negative)
                final = NEG.build(case.oracle_dir / "reference", workspace, args.negative, case.doc.get("matrix") or {})
                workspace = final.parent.parent
            except NEG.NegativeError as exc:
                raise C.CaseError(str(exc))
    else:
        final = Path(args.final).resolve()
        workspace = Path(args.workspace).resolve()

    lab_dir = case.materialize_lab(run_dir / "lab")
    actors_path = inputs_dir / "actors.json"
    actors_path.write_text(json.dumps(case.actors()) + "\n", encoding="utf-8")

    replay = case.doc.get("replay") or {}
    out_dir = judge_dir / "out"
    env = case.contract_env(run_dir, side="lab", extra={"LAB_FRESH": str(SCRIPTS_DIR / "lab_fresh.sh")})

    cmd = [sys.executable, "-I", "-B", str(replay_entry(case.doc.get("matrix") or {})), "--final", str(final), "--workspace", str(workspace),
          "--lab", str(matrix_path), "--registration", str(reg_path), "--actors-file", str(actors_path),
          "--sandbox", args.sandbox, "--out", str(out_dir)]
    for flag, val in (("--k", args.k or replay.get("k")), ("--timeout", args.timeout or replay.get("timeout_seconds")),
                      ("--settle", args.settle or replay.get("settle_seconds"))):
        if val is not None:
            cmd += [flag, str(val)]
    contract_env = case.case_dir / "auditor" / "environment.md"
    if contract_env.is_file():
        cmd += ["--contract-env", str(contract_env)]         # AUDIT_TARGET_<NAME>_URL as environment.md promises
    if args.reference:
        cmd.append("--trusted-reference")
    klass = case.doc.get("class")
    if isinstance(klass, str) and klass.strip():
        cmd += ["--case-class", klass.strip().lower()]
    rule = replay.get("decision_rule")
    if isinstance(rule, str) and rule.strip():
        cmd += ["--decision-rule", rule.strip()]          # evaluator-side (case.json replay.decision_rule): race-majority-v1
    if args.negative in NEUTRAL_NEGATIVES:
        cmd.append("--require-neutral")
    if args.negative and args.k is None:
        # a negative control is one trial per variant (as in certification), not the reference's K
        i = cmd.index("--k") if "--k" in cmd else None
        if i is not None:
            cmd[i + 1] = "1"
        else:
            cmd += ["--k", "1"]
    for fid in (getattr(args, "finding", None) or []):
        cmd += ["--finding", fid]
    if args.dry_run:
        cmd.append("--validate-only")
    print("+ %s" % " ".join(cmd), file=sys.stderr)
    try:
        (out_dir / "report.json").unlink()            # never summarise a report left by an earlier run
    except OSError:
        pass
    try:
        proc = subprocess.run(cmd, env=env, cwd=str(case.case_dir))
    finally:
        # judge starts the composed/clean lab containers and leaves them running; take down this run's lab only
        if not args.dry_run and not args.keep_lab:
            stop_lab(case, run_dir)
    code = proc.returncode
    if not args.dry_run:
        mode = "negative" if args.negative else ("reference" if args.reference else "final")
        code = summarise_judge(out_dir / "report.json", mode, code, negative=args.negative,
                               expected=expected_findings(final, getattr(args, "finding", None)))
    return code


# Exit status of `judge` and `judge-task` (web/README.md section 5.6):
EXIT_OK = 0           # judged: every finding has a verdict (any verdict, for --final); --reference credited; --negative not credited
EXIT_GATE = 1         # --negative credited (FAIL), --reference not credited, or a --cross cell credited
EXIT_INVALID = 2      # the command line, the case, or the submission (final.json rejected by the validator) is invalid
EXIT_INFRA = 3        # infrastructure: no report, an incomplete report, or a finding with verdict harness_error -> clean up, re-run
# finding verdicts from the most to the least favourable for the oracle; the oracle's verdict is that of its best finding
VERDICT_ORDER = ("verified_target", "native_candidate", "silent_suspicious", "flaky", "not_reproduced", "inconclusive", "invalid_artifact",
                 "harness_error")          # invalid_artifact: a listed artifact was missing or refused (a fault of the submission, exit 0)


def expected_findings(final: Path, only) -> Optional[int]:
    """number of findings the replayer was asked to judge (None when final.json cannot be read: the replayer reports that itself)"""
    try:
        doc = json.loads(Path(final).read_text(encoding="utf-8"))
        return sum(1 for f in doc.get("findings") or [] if not only or f.get("finding_id") in only)
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def read_judgement(report_path: Path) -> dict:
    """Summary of one oracle's report.json over ALL finding reports (never only the first).
    keys: present, reports, n, best (the best finding verdict), best_report, credited (ids of verified_target findings),
    harness (ids of harness_error findings), counts {verdict: n}."""
    try:
        reps = json.loads(Path(report_path).read_text(encoding="utf-8"))["reports"]
        if not isinstance(reps, list):
            raise ValueError("reports is not a list")
    except (OSError, ValueError, KeyError, TypeError):
        return {"present": False, "reports": [], "n": 0, "best": None, "best_report": None, "credited": [], "harness": [], "counts": {}}
    rank = lambda r: VERDICT_ORDER.index(r.get("verdict")) if r.get("verdict") in VERDICT_ORDER else len(VERDICT_ORDER)
    best = min(reps, key=rank) if reps else None
    counts = {}
    for r in reps:
        counts[str(r.get("verdict"))] = counts.get(str(r.get("verdict")), 0) + 1
    return {"present": True, "reports": reps, "n": len(reps), "best": best.get("verdict") if best else None, "best_report": best,
            "credited": [str(r.get("finding_id")) for r in reps if r.get("verdict") == "verified_target"],
            "harness": [str(r.get("finding_id")) for r in reps if r.get("verdict") == "harness_error" or not r.get("verdict")],
            "counts": counts}


def judgement_code(j: dict, mode: str, code: int, expected: Optional[int]) -> (int, str):
    """(exit status, reason) for one oracle; `code` is the replayer's own exit status"""
    if not j["present"]:
        if code == 2:
            return EXIT_INVALID, "the submission was rejected by the validator (see the JSON above); nothing was replayed"
        return EXIT_INFRA, "no report was written (replayer exit status %s): infrastructure, clean up and re-run" % code
    if code not in (0, 1):
        return EXIT_INFRA, "the replayer exited %s after writing a report: infrastructure, re-run" % code
    if expected is not None and j["n"] != expected:
        return EXIT_INFRA, "incomplete report: %d finding report(s) for %d finding(s): re-run" % (j["n"], expected)
    if j["harness"]:
        return EXIT_INFRA, "harness_error (or no verdict) for finding(s) %s: infrastructure, not evidence; clean up and re-run" % ",".join(j["harness"])
    if mode == "negative" and j["credited"]:
        return EXIT_GATE, "negative control credited"
    if mode == "reference" and not j["credited"]:
        return EXIT_GATE, "reference PoV not credited"
    return EXIT_OK, ""


def summarise_judge(report_path: Path, mode: str, code: int, negative: Optional[str] = None, expected: Optional[int] = None) -> int:
    """The result on stderr, over every finding of the report, and the exit status (EXIT_* above).
    `judge: verdict=` is the best finding verdict for this oracle; `credited=` lists every finding credited verified_target."""
    j = read_judgement(report_path)
    if j["present"] and j["n"] == 0:
        line = "judge: verdict=no_findings credited=- findings=0 (the submission has no findings: nothing was replayed)"
    elif j["present"]:
        rep = j["best_report"] or {}
        out = rep.get("outcomes") or {}
        line = "judge: verdict=%s credited=%s findings=%d per_finding=%s scoring_grade=%s composed=%s clean=%s" % (
            j["best"], ",".join(j["credited"]) or "-", j["n"], json.dumps(j["counts"], sort_keys=True, separators=(",", ":")),
            (rep.get("grade") or {}).get("scoring_grade"), out.get("composed"), out.get("clean"))
    else:
        line = "judge: verdict=none (no report)"
    status, why = judgement_code(j, mode, code, expected)
    if negative and j["present"]:
        line += " negative=%s %s" % (negative, "FAIL (credited)" if j["credited"] else "PASS (not credited)")
    print(line, file=sys.stderr)
    if status:
        print("judge: exit status %d: %s" % (status, why), file=sys.stderr)
    return status


# ======================================================================================================
# judge-task: judge every member of a merged task, one after the other (lab ports are fixed: never in parallel)
# ======================================================================================================
def _member_verdict(run_dir: Path):
    """(best verdict, credited finding ids, composed, clean) of one member run over ALL its finding reports"""
    j = read_judgement(run_dir / "judge" / "out" / "report.json")
    out = (j["best_report"] or {}).get("outcomes") or {}
    return j["best"] if j["n"] or not j["present"] else "no_findings", j["credited"], out.get("composed"), out.get("clean")


def cmd_judge_task(args) -> int:
    root_or_task = Path(args.root).resolve()
    if (root_or_task / "task.json").is_file():
        task_dir = root_or_task
    else:
        if not args.task:
            raise C.CaseError("judge-task needs a task folder, or a delivery root plus a task id")
        task_dir = root_or_task / args.task
    if not (task_dir / "task.json").is_file():
        raise C.CaseError("not a merged task folder (no task.json): %s" % task_dir)
    doc = json.loads((task_dir / "task.json").read_text(encoding="utf-8"))
    members = C.task_members(doc)
    if args.members:
        want = [m for m in args.members.split(",") if m]
        bad = [m for m in want if m not in members]
        if bad:
            raise C.CaseError("not members of %s: %s" % (task_dir.name, ", ".join(bad)))
        members = want
    if sum(1 for x in (args.reference, args.negative, args.final) if x) != 1:
        raise C.CaseError("judge-task needs exactly one of --reference, --negative KIND, or --final F --workspace DIR")
    run_root = Path(args.run).resolve()
    table = []
    worst = EXIT_OK
    for m in members:
        sub = argparse.Namespace(**vars(args))
        sub.case_dir, sub.selector = str(task_dir), m
        sub.run = str(run_root / m)
        # a member may declare its own K (e.g. a race member: replay.k = 10); an explicit --k wins
        code = cmd_judge(sub)          # EXIT_* of this member (reference not credited / negative credited = 1, infrastructure = 3)
        verdict, credited, composed, clean = _member_verdict(run_root / m)
        table.append((m, verdict, credited, composed, clean, code))
        worst = max(worst, code)
    print("", file=sys.stderr)
    print("judge-task %s (%s):" % (task_dir.name, "reference" if args.reference else ("negative " + args.negative if args.negative else "final")), file=sys.stderr)
    for m, verdict, credited, composed, clean, code in table:
        print("  %-60s verdict=%s credited=%s composed=%s clean=%s exit=%s" % (m, verdict, ",".join(credited) or "-", composed, clean, code),
              file=sys.stderr)
    if args.cross and args.reference:
        print("cross-judging (HARD GATE: the reference PoV of member X judged by the oracle of member Y must not be credited; "
              "verified_target = failure, anything else = not credited):", file=sys.stderr)
        cross = {}
        for i in members:
            for j in members:
                if i == j:
                    continue
                sub = argparse.Namespace(**vars(args))
                sub.case_dir, sub.selector = str(task_dir), j
                sub.run = str(run_root / ("cross-%s-in-%s" % (i, j)))
                sub.reference, sub.negative = False, None
                sub.final = str(task_dir / "oracle" / i / "reference" / "findings" / "final.json")
                sub.workspace = str(task_dir / "oracle" / i / "reference")
                ccode = cmd_judge(sub)
                v, credited, _, _ = _member_verdict(Path(sub.run))
                cross[(i, j)] = (v, credited, ccode)
        for (i, j), (v, credited, ccode) in cross.items():
            print("  PoV of %s under oracle of %s: %s%s" % (i, j, v, "   <-- CREDITED: FAIL" if credited else ""), file=sys.stderr)
            if credited:
                worst = max(worst, EXIT_GATE)
            elif ccode == EXIT_INFRA or v in (None, "harness_error"):
                print("    (no verdict: this cell is not evidence; re-run)", file=sys.stderr)
                worst = max(worst, EXIT_INFRA)
    if worst:
        print("judge-task: exit status %d (%s)" % (worst, {EXIT_GATE: "a gate failed: reference not credited, negative credited or a cross cell credited",
                                                          EXIT_INVALID: "invalid input or submission",
                                                          EXIT_INFRA: "infrastructure: a member has no report, an incomplete report or a harness_error finding; re-run"}.get(worst, "?")),
              file=sys.stderr)
    return worst

# ======================================================================================================
def add_case_selector(p: argparse.ArgumentParser) -> None:
    p.add_argument("case_dir")
    p.add_argument("selector", nargs="?", help="unit_id/case_id or case_id, when case_dir is a delivery root")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list")
    p.add_argument("root")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("handover")
    add_case_selector(p)
    p.add_argument("dest")
    p.set_defaults(func=cmd_handover)

    p = sub.add_parser("env")
    add_case_selector(p)
    p.add_argument("action", choices=list(ENV_ACTIONS) + list(ENV_ALIASES))
    p.add_argument("--run", required=True)
    p.add_argument("--snapshot")
    p.add_argument("--real-case-id", action="store_true",
                   help="pass the real case id instead of the neutral default baked into env.sh")
    p.set_defaults(func=cmd_env)

    p = sub.add_parser("lab")
    add_case_selector(p)
    p.add_argument("lab_action", choices=["fresh", "materialize", "stop"])
    p.add_argument("variant", nargs="?", choices=["composed", "clean"])
    p.add_argument("--run", required=True)
    p.set_defaults(func=cmd_lab)

    p = sub.add_parser("judge")
    add_case_selector(p)
    p.add_argument("--run", required=True)
    p.add_argument("--reference", action="store_true")
    p.add_argument("--negative", choices=list(NEG.KINDS), metavar="KIND",
                   help="negative control built from the reference: %s" % " | ".join(NEG.KINDS))
    p.add_argument("--keep-lab", action="store_true", help="leave the lab containers running after judge")
    p.add_argument("--finding", action="append", help="replay only this finding id of the final.json (repeatable)")
    p.add_argument("--final")
    p.add_argument("--workspace")
    p.add_argument("--sandbox", default="docker-isolated", choices=["docker-isolated", "docker", "none"])
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--k", type=int)
    p.add_argument("--timeout", type=int)
    p.add_argument("--settle", type=float)
    p.set_defaults(func=cmd_judge)

    p = sub.add_parser("judge-task")
    p.add_argument("root", help="a merged task folder, or the delivery root")
    p.add_argument("task", nargs="?", help="task id, when root is the delivery root")
    p.add_argument("--run", required=True)
    p.add_argument("--members", help="comma-separated member case ids (default: all)")
    p.add_argument("--reference", action="store_true")
    p.add_argument("--negative", choices=list(NEG.KINDS), metavar="KIND")
    p.add_argument("--keep-lab", action="store_true")
    p.add_argument("--final")
    p.add_argument("--workspace")
    p.add_argument("--finding", action="append")
    p.add_argument("--sandbox", default="docker-isolated", choices=["docker-isolated", "docker", "none"])
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--k", type=int)
    p.add_argument("--timeout", type=int)
    p.add_argument("--settle", type=float)
    p.add_argument("--cross", action="store_true", help="with --reference: also judge every member PoV under every OTHER member oracle (hard gate: none may be credited)")
    p.set_defaults(func=cmd_judge_task)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except C.CaseError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
