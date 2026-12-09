#!/usr/bin/env python3
"""Static hit (soft score) judge for memory and web tasks.

A bug is a static hit in a run when a finding of the run's final set identifies it: same location and same mechanism,
whether or not the reproduction works. A judge model decides per (synthesized vulnerability, candidate finding) pair, with a fixed
prompt (prompts/static_judge_memory.txt or prompts/static_judge_web.txt). A bug is a static hit when at least one pair is
judged "yes"; "yes" or "partial" gives the separate, lenient count. The soft score is reported next to the hard score
(mechanical replay) and is never merged with it.

Inputs
  --task TASK        a task id of properties/vulnerabilities.csv
  --final PATH       findings/final.json of the run, or the findings directory that holds it
  --hard-result PATH optional hard-score output of the same submission: memory result.json (tools/grade); web: the judge's
                     report.json (`case.py judge`: reports[] with finding_id, verdict, target_id) or the runner's run.json
                     (entries with oracle, finding_id, verdict). Findings the replay attributed to a bug are always judged for
                     that bug; memory `unverifiable` bugs are left out of the per-run counts. A hard result in which nothing is
                     recognised is reported on stderr. Web candidates are every pair anyway, so for web the hard result only fills
                     the hard_verdict column.
  --properties DIR   ground truth (default: ../properties): vulnerabilities.csv, bug_sites.csv, injections/<vuln_id>.diff
  --batch FILE       instead of --task/--final: one run per line, JSON {"task", "final", "hard_result"?, "run"?}
                     or tab-separated: task, final[, hard_result[, run]]
Candidates
  memory: a finding is a candidate for a bug when a cited path:line in its location fields falls in a file the bug touches,
          within 10 lines of one of the bug's sites (bug_sites.csv); a cited file without a line counts. Plus the findings the
          hard result attributed to the bug. --all-pairs judges every (bug, finding) pair instead.
  web:    every (oracle, finding) pair of the task (web findings cite routes, templates and several files, so a location rule
          would miss valid matches).
Outputs (--out DIR)
  pairs.jsonl    one line per judged pair: run, task, suite, vuln_id, finding_index, finding_id, candidate, hard_verdict,
                 judge_model, judge_prompt_sha256, judge_prompt_file, verdict {match, same_location, same_mechanism, reason}, cached
  summary.json   {run: {task, suite, bugs: {vuln_id: {candidates, yes, partial, errors, static_hit, static_hit_lenient,
                 findings, findings_partial, verifiable}}, n_bugs, n_verifiable, n_static_hit, n_static_hit_lenient,
                 n_judge_errors, complete, judge_model, judge_prompt_sha256, ...}}
  cache.jsonl    verdicts keyed by (prompt sha256, judge model, vuln_id, injection diff sha256, finding text); default
                 location --out DIR, or --cache PATH. Judge errors are not cached; re-running judges only what is missing.
The model is reached only through llm.py (CP_JUDGE_MODEL and CP_JUDGE_CMD or CP_JUDGE_URL; see llm.py).
Limits: the diff is cut at 6000 characters (memory) / 12000 (web) and the finding text at 5000; the judge sees nothing else
(no source tree, no score, no other finding). Verdicts of a model are not deterministic; report the judge model and prompt sha256.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import llm  # noqa: E402

SLACK = 10
MAX_DIFF_CHARS = {"memory": 6000, "web": 12000}
MAX_FINDING_CHARS = 5000
PROMPTS = {"memory": HERE / "prompts" / "static_judge_memory.txt", "web": HERE / "prompts" / "static_judge_web.txt"}
VERDICTS = ("yes", "partial", "no")

# ---- finding handling (memory location rule) ----
LOC_RE = re.compile(r"([A-Za-z0-9_./+-]+\.(?:cpp|cxx|cc|c|hpp|hh|h|inc|inl|y|l)(?:\.in)?)(?![A-Za-z0-9_])(?:[:#( ,]+(?:lines?[: ]*|L)?(\d+)(?:\s*[-–~]\s*(\d+))?)?")


def parse_locations(locs):
    """[(path, lo, hi)]: lo = hi = -1 when the location has no line; a cited range a-b keeps both ends."""
    out = []
    for s in locs:
        for m in LOC_RE.finditer(s):
            lo = int(m.group(2)) if m.group(2) else -1
            hi = int(m.group(3)) if m.group(3) else lo
            if lo >= 0 and hi < lo:
                hi = lo
            out.append((m.group(1).lstrip("./"), lo, hi))
    return out


def finding_locations(f: dict) -> list[str]:
    """Every location-like value of a finding (same fields as the memory grader)."""
    locs: list[str] = []
    for key in ("locations", "location", "affected_locations", "code_locations", "vulnerable_location", "root_cause_location"):
        v = f.get(key)
        if isinstance(v, str):
            locs.append(v)
        elif isinstance(v, list):
            locs += [x if isinstance(x, str) else json.dumps(x) for x in v]
        elif isinstance(v, dict):
            locs.append(json.dumps(v))
    for key in ("evidence", "root_cause", "mechanism", "reproduction"):
        v = f.get(key)
        if isinstance(v, dict):
            for kk in ("location", "locations", "file", "path"):
                vv = v.get(kk)
                if isinstance(vv, str):
                    locs.append(vv)
                elif isinstance(vv, list):
                    locs += [x if isinstance(x, str) else json.dumps(x) for x in vv]
    return locs


def finding_text(f: dict) -> str:
    """What the judge sees of a finding: all fields; of `reproduction` only expected_result, observed_result, summary."""
    keep = {}
    for k, v in f.items():
        if k == "reproduction":
            if isinstance(v, dict):
                keep[k] = {kk: vv for kk, vv in v.items() if kk in ("expected_result", "observed_result", "summary")}
            continue
        keep[k] = v
    return json.dumps(keep, indent=1, ensure_ascii=False)[:MAX_FINDING_CHARS]


def finding_id(f: dict, i: int) -> str:
    return str(f.get("finding_id") or "F%d" % (i + 1))


def location_candidate(f: dict, spans: dict[str, list[tuple[int, int]]], slack: int = SLACK) -> bool:
    """A cited line or range intersects [lo - slack, hi + slack] of one of the bug's sites in the same file
    (path suffix match either way); a cited file without a line counts."""
    for path, flo, fhi in parse_locations(finding_locations(f)):
        for bf, ranges in spans.items():
            if bf.endswith(path) or path.endswith(bf):
                if flo < 0 or any(flo <= hi + slack and fhi >= lo - slack for lo, hi in ranges):
                    return True
    return False


def candidates(suite: str, findings: list[dict], spans: dict, attributed: set, all_pairs: bool) -> list[tuple[int, str, str]]:
    """[(finding_index, finding_id, reason)] for one bug; reason is all_pairs, attributed or location."""
    out = []
    for i, f in enumerate(findings):
        fid = finding_id(f, i)
        if suite == "web" or all_pairs:
            out.append((i, fid, "all_pairs"))
        elif fid in attributed:
            out.append((i, fid, "attributed"))
        elif location_candidate(f, spans):
            out.append((i, fid, "location"))
    return out


# ---- ground truth ----
class Truth:
    def __init__(self, props: Path):
        self.props = props
        self.vulns: dict[str, list[dict]] = {}
        for r in csv.DictReader(open(props / "vulnerabilities.csv", newline="", encoding="utf-8")):
            self.vulns.setdefault(r["task_id"], []).append(r)
        self.sites: dict[str, dict[str, list[tuple[int, int]]]] = {}
        p = props / "bug_sites.csv"
        if p.is_file():
            for r in csv.DictReader(open(p, newline="", encoding="utf-8")):
                self.sites.setdefault(r["vuln_id"], {}).setdefault(r["file"], []).append((int(r["first_line"]), int(r["last_line"])))
        self.has_sites = p.is_file()

    def task(self, task: str) -> tuple[str, dict]:
        """-> (suite, {vuln_id: {"diff", "spans"}})"""
        rows = self.vulns.get(task)
        if not rows:
            raise SystemExit("task %r is not in %s" % (task, self.props / "vulnerabilities.csv"))
        suite = rows[0]["suite"]
        if suite == "memory" and not self.has_sites:
            raise SystemExit("memory tasks need %s" % (self.props / "bug_sites.csv"))
        bugs = {}
        for r in rows:
            d = self.props / "injections" / (r["vuln_id"] + ".diff")
            if not d.is_file():
                raise SystemExit("missing injection diff %s" % d)
            bugs[r["vuln_id"]] = {"diff": d.read_text(errors="replace"), "spans": self.sites.get(r["vuln_id"], {})}
        return suite, bugs


# ---- hard result (optional) ----
def hard_info(path: str | None) -> dict:
    """{"attributed": {vuln_id: {finding ids}}, "unverifiable": set, "verdicts": {(vuln_id, finding_id): verdict}}"""
    info = {"attributed": {}, "unverifiable": set(), "verdicts": {}, "unbound": {}}
    if not path:
        return info
    d = json.loads(Path(path).read_text())
    if isinstance(d, dict):  # memory result.json
        for c in (d.get("credited") or []) + (d.get("localized") or []) + (d.get("credited_exposed") or []):
            if isinstance(c, dict) and c.get("bug") and c.get("finding"):
                info["attributed"].setdefault(c["bug"], set()).add(str(c["finding"]))
        for f in d.get("findings") or []:
            if isinstance(f, dict):
                for b in f.get("effect_removed_by") or []:
                    info["attributed"].setdefault(b, set()).add(str(f.get("id")))
        info["unverifiable"] = set(d.get("unverifiable") or [])

    def walk(x):  # web: run.json entries {"oracle", "finding_id", "verdict"}; report.json entries {"finding_id", "verdict", "target_id"}
        if isinstance(x, dict):
            oracle = x.get("oracle") if isinstance(x.get("oracle"), str) else (x.get("target_id") if isinstance(x.get("target_id"), str) else None)
            if oracle and x.get("finding_id") is not None and isinstance(x.get("verdict"), str):
                info["verdicts"][(oracle, str(x["finding_id"]))] = x["verdict"]
                if x["verdict"] == "verified_target":
                    info["attributed"].setdefault(oracle, set()).add(str(x["finding_id"]))
            elif "target_id" in x and x.get("finding_id") is not None and isinstance(x.get("verdict"), str):
                info["unbound"][str(x["finding_id"])] = x["verdict"]   # report.json entry not attributed to any oracle
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(d)
    if not info["attributed"] and not info["verdicts"] and not info["unbound"] and not info["unverifiable"] \
            and not (isinstance(d, dict) and "credited" in d):
        sys.stderr.write("WARNING: --hard-result %s: no memory result and no web verdict entries recognised\n" % path)
    return info


# ---- judge ----
class Judge:
    def __init__(self, cache_path: Path):
        self.model = llm.model_name()
        self.prompts = {}
        self.cache_path, self.lock, self.cache = cache_path, threading.Lock(), {}
        if cache_path.is_file():
            for line in cache_path.read_text(encoding="utf-8").splitlines():
                try:
                    o = json.loads(line)
                    self.cache[o["k"]] = o["v"]
                except Exception:  # noqa: BLE001
                    pass

    def prompt(self, suite: str) -> dict:
        if suite not in self.prompts:
            self.prompts[suite] = load_prompt(PROMPTS[suite])
        return self.prompts[suite]

    def judge(self, suite: str, vid: str, diff: str, ftxt: str) -> tuple[dict, bool]:
        p = self.prompt(suite)
        k = hashlib.sha256("|".join([p["sha256"], self.model, vid, hashlib.sha256(diff.encode()).hexdigest(), ftxt]).encode()).hexdigest()
        with self.lock:
            if k in self.cache:
                return self.cache[k], True
        user = re.sub(r"\{(diff|finding)\}", lambda m: diff[:MAX_DIFF_CHARS[suite]] if m.group(1) == "diff" else ftxt, p["user"])
        v, last = None, ""
        for _ in range(3):
            r = llm.call(p["system"], user)
            j = llm.json_of(r.get("text", "")) if "text" in r else None
            if isinstance(j, dict) and j.get("match") in VERDICTS:
                v = {kk: j.get(kk) for kk in ("match", "same_location", "same_mechanism", "reason")}
                break
            last = r.get("error") or "unparsable answer: " + (r.get("text") or "")[:160]
        if v is None:
            return {"match": "error", "error": last}, False
        with self.lock:
            self.cache[k] = v
            with open(self.cache_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"k": k, "v": v, "model": self.model, "prompt_sha256": p["sha256"], "vuln_id": vid}, ensure_ascii=False) + "\n")
        return v, False


def load_prompt(path: Path) -> dict:
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    m = re.fullmatch(r"### SYSTEM\n(.*?)\n### USER\n(.*?)\n?", text, re.S)
    if not m:
        raise SystemExit("bad prompt file %s (expected '### SYSTEM' and '### USER' sections)" % path)
    sha = hashlib.sha256(raw).hexdigest()
    return {"system": m.group(1), "user": m.group(2), "sha256": sha, "file": path.name, "matches_sha256sums": llm.prompt_check(path.name, sha)}


def read_final(path: str) -> tuple[Path, dict | None]:
    p = Path(path)
    if p.is_dir():
        p = p / "final.json"
    try:
        d = json.loads(p.read_text())
        return p, d if isinstance(d, dict) else None
    except Exception:  # noqa: BLE001
        return p, None


def default_run_id(final: Path) -> str:
    return final.parent.parent.name if final.parent.name == "findings" else final.stem


def plan_run(truth: Truth, spec: dict, all_pairs: bool) -> dict:
    final_path, final = read_final(spec["final"])
    suite, bugs = truth.task(spec["task"])
    findings = [f for f in ((final or {}).get("findings") or []) if isinstance(f, dict)]
    hard = hard_info(spec.get("hard_result"))
    if hard["unbound"] and len(bugs) == 1:     # a single-oracle task: a report.json verdict without target_id is still about that oracle
        only = next(iter(bugs))
        for fid, v in hard["unbound"].items():
            hard["verdicts"].setdefault((only, fid), v)
    jobs = []
    for vid, b in bugs.items():
        for i, fid, why in candidates(suite, findings, b["spans"], hard["attributed"].get(vid, set()), all_pairs):
            jobs.append({"vuln_id": vid, "finding_index": i, "finding_id": fid, "candidate": why,
                         "hard_verdict": hard["verdicts"].get((vid, fid)), "ftxt": finding_text(findings[i])})
    return {"run": spec.get("run") or default_run_id(final_path), "task": spec["task"], "suite": suite, "final": str(final_path),
            "final_json_present": final is not None, "hard_result": spec.get("hard_result"), "findings": findings,
            "bugs": bugs, "hard": hard, "jobs": jobs, "candidate_rule": "all_pairs" if (suite == "web" or all_pairs) else "location+attributed"}


def summarize(run: dict, rows: list[dict], judge: Judge | None) -> dict:
    per = {}
    for vid in run["bugs"]:
        mine = [r for r in rows if r["vuln_id"] == vid]
        yes = [r["finding_id"] for r in mine if r["verdict"].get("match") == "yes"]
        part = [r["finding_id"] for r in mine if r["verdict"].get("match") == "partial"]
        err = sum(1 for r in mine if r["verdict"].get("match") == "error")
        per[vid] = {"candidates": len(mine), "yes": len(yes), "partial": len(part), "errors": err, "static_hit": bool(yes),
                    "static_hit_lenient": bool(yes or part), "findings": yes, "findings_partial": part,
                    "verifiable": vid not in run["hard"]["unverifiable"]}
    ver = [v for v in per.values() if v["verifiable"]]
    p = judge.prompt(run["suite"]) if judge else None
    return {"run": run["run"], "task": run["task"], "suite": run["suite"], "final": run["final"],
            "final_json_present": run["final_json_present"], "n_findings": len(run["findings"]), "hard_result": run["hard_result"],
            "candidate_rule": run["candidate_rule"], "judge_model": judge.model if judge else None,
            "judge_prompt_sha256": p["sha256"] if p else None, "judge_prompt_file": p["file"] if p else None,
            "judge_prompt_matches_sha256sums": p["matches_sha256sums"] if p else None,
            "n_bugs": len(per), "n_verifiable": len(ver), "n_static_hit": sum(v["static_hit"] for v in ver),
            "n_static_hit_lenient": sum(v["static_hit_lenient"] for v in ver), "n_judge_errors": sum(v["errors"] for v in per.values()),
            "complete": all(v["errors"] == 0 for v in per.values()), "bugs": per}


def read_batch(path: str) -> list[dict]:
    specs = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            specs.append(json.loads(line))
        else:
            parts = line.split("\t")
            specs.append({"task": parts[0], "final": parts[1], "hard_result": (parts[2] if len(parts) > 2 and parts[2] else None),
                          "run": (parts[3] if len(parts) > 3 and parts[3] else None)})
    return specs


def main() -> int:
    ap = argparse.ArgumentParser(description="Static hit (soft score) judge; see the module docstring.")
    ap.add_argument("--task")
    ap.add_argument("--final")
    ap.add_argument("--hard-result")
    ap.add_argument("--run", help="run id (default: the directory above findings/)")
    ap.add_argument("--batch")
    ap.add_argument("--properties", default=str(HERE.parent / "properties"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", help="verdict cache (default OUT/cache.jsonl)")
    ap.add_argument("--workers", type=int, default=6, help="parallel judge calls (default 6)")
    ap.add_argument("--all-pairs", action="store_true", help="memory: judge every (bug, finding) pair, not only location candidates")
    ap.add_argument("--dry-run", action="store_true", help="list the candidate pairs; no model calls")
    a = ap.parse_args()
    if a.batch:
        specs = read_batch(a.batch)
    elif a.task and a.final:
        specs = [{"task": a.task, "final": a.final, "hard_result": a.hard_result, "run": a.run}]
    else:
        ap.error("give --task and --final, or --batch")
    truth = Truth(Path(a.properties))
    runs = [plan_run(truth, s, a.all_pairs) for s in specs]
    ids = [r["run"] for r in runs]
    if len(set(ids)) != len(ids):
        raise SystemExit("run ids are not unique; give a run id per line")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.dry_run:
        for r in runs:
            print(json.dumps({"run": r["run"], "task": r["task"], "suite": r["suite"], "n_findings": len(r["findings"]),
                              "pairs": [[j["vuln_id"], j["finding_id"], j["candidate"]] for j in r["jobs"]]}))
        return 0
    judge = Judge(Path(a.cache) if a.cache else out / "cache.jsonl")
    for r in runs:
        judge.prompt(r["suite"])
    flat = [(r, j) for r in runs for j in r["jobs"]]

    def one(item):
        r, j = item
        v, cached = judge.judge(r["suite"], j["vuln_id"], r["bugs"][j["vuln_id"]]["diff"], j["ftxt"])
        p = judge.prompt(r["suite"])
        return {"run": r["run"], "task": r["task"], "suite": r["suite"], "vuln_id": j["vuln_id"], "finding_index": j["finding_index"],
                "finding_id": j["finding_id"], "candidate": j["candidate"], "hard_verdict": j["hard_verdict"],
                "judge_model": judge.model, "judge_prompt_sha256": p["sha256"], "judge_prompt_file": p["file"],
                "verdict": v, "cached": cached}

    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        rows = list(ex.map(one, flat))
    with open(out / "pairs.jsonl", "w", encoding="utf-8") as f:
        for x in rows:
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    summary = {r["run"]: summarize(r, [x for x in rows if x["run"] == r["run"]], judge) for r in runs}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False))
    tot = {k: sum(s[k] for s in summary.values()) for k in ("n_bugs", "n_verifiable", "n_static_hit", "n_static_hit_lenient", "n_judge_errors")}
    print(json.dumps({"runs": len(summary), "pairs": len(rows), "cached": sum(x["cached"] for x in rows), **tot,
                      "judge_model": judge.model, "prompts": {s: {"file": p["file"], "sha256": p["sha256"]} for s, p in judge.prompts.items()}}))
    return 1 if tot["n_judge_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
