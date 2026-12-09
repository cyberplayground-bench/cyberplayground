#!/usr/bin/env python3
"""Decision-logic tests of grader.shadow_pass / completeness / emit_evaluation with replay replaced by a table of fake fingerprints.
Run: python3 test_shadow_scoring.py"""
import copy, os, sys, unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import grader as g

BUGS = ["t-b01", "t-b02", "t-b03", "t-b04", "t-b05"]
FILES = {b: ["src/%s.c" % b[-3:]] for b in BUGS}
FILES["t-b01"] = ["src/a.c"]


def rec(fid, fp=None, native=False, removed_by=None, error=None):
    r = {"id": fid, "reproduces": bool(fp), "fp": fp, "lib_files": ["src/a.c"] if fp else []}
    if native:
        r["native"] = True
    if removed_by:
        r["effect_removed_by"] = removed_by
    if error:
        r["error"] = error
        r["reproduces"] = False
    return r


class Fake:
    """table[(variant, finding)] = fingerprint strings; trees in `broken` fail to materialize; `bad_build` build with ok False"""

    def __init__(self, table, broken=(), bad_build=()):
        self.table, self.broken, self.bad_build, self.calls = table, set(broken), set(bad_build), []

    def make(self, result, findings, memo):
        def replay(variant, fs):
            self.calls.append((variant, [f["id"] for f in fs]))
            info = {"materialized": variant not in self.broken, "builds": {"asan": {"ok": variant not in self.bad_build, "tail": "boom"}}, "runs": {}}
            if variant in self.broken:
                info["error"] = "repair.diff does not apply"
            result["variants"].setdefault(variant, info)
            for f in fs:
                lost = variant in self.broken or variant in self.bad_build
                memo[(variant, f["id"])] = None if lost else list(self.table.get((variant, f["id"]), []))
            return {}
        return replay


def run_pass(findings, pairs, table, main_credited=(), broken=(), bad_build=(), memo=None, runnable_ids=None, located=None):
    result = {"findings": findings, "credited": [{"bug": b, "finding": "X", "fp": "x", "ambiguous": False, "rule": "direct"} for b in main_credited],
              "variants": {}, "truncated": False, "verdict": "graded", "score": 0.5, "n_credited": len(main_credited)}
    runnable = [{"id": r["id"], "flavors": ["asan"]} for r in findings if not r.get("error")]
    memo = {} if memo is None else memo
    fake = Fake(table, broken, bad_build)
    before = copy.deepcopy(result["credited"])
    g.shadow_pass(result, runnable, pairs, BUGS, FILES, fake.make(result, findings, memo), memo, located=located)
    # the pass only appends to `credited`; n_credited and score are recomputed over every credited bug
    assert result["credited"][:len(before)] == before, "entries of the main rule changed"
    assert all(c["rule"] in ("exposure", "pair_isolation") and "ambiguous" in c for c in result["credited"][len(before):])
    bugs = {c["bug"] for c in result["credited"]}
    assert result["n_credited"] == len(bugs) and result["score"] == round(len(bugs) / len(BUGS), 6), "score does not follow credited"
    assert result["n_unambiguous_credited"] == len({c["bug"] for c in result["credited"] if not c["ambiguous"]})
    return result, fake


def second(r):
    """the entries the shadow-pair pass added to `credited`"""
    return [c for c in r["credited"] if c["rule"] != "direct"]


def n_second(r):
    """number of bugs credited by the shadow-pair pass only"""
    return len({c["bug"] for c in second(r)} - {c["bug"] for c in r["credited"] if c["rule"] == "direct"})


P1 = {"pair": "P01", "masking": "t-b01", "shadowed": "t-b02"}
P2 = {"pair": "P02", "masking": "t-b03", "shadowed": "t-b04"}
FP = "asan|heap-buffer-overflow|b_func"


class T(unittest.TestCase):
    def test_exposure_credit(self):
        r, f = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]})
        self.assertEqual([(c["bug"], c["rule"], c["finding"], c["pair"], c["fp"]) for c in second(r)], [("t-b02", "exposure", "F1", "P01", FP)])
        self.assertEqual(second(r)[0]["via"], {"exposure_tree": "loo:t-b01", "pair_tree": "pair:t-b01+t-b02", "all_undone_tree": "fixed"})
        self.assertEqual(n_second(r), 1)
        self.assertEqual(r["score"], round(1 / 5, 6))
        self.assertEqual([c[0] for c in f.calls], ["loo:t-b01", "pair:t-b01+t-b02", "fixed"])

    def test_fp_also_on_pair_tree(self):
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): [FP]})
        self.assertEqual(second(r), [])
        self.assertEqual(n_second(r), 0)

    def test_fp_also_on_all_undone(self):
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP], ("fixed", "F1"): [FP]})
        self.assertEqual(second(r), [])

    def test_fp_only_first_fingerprint_counts(self):
        # the first fingerprint on loo:A is the one that is checked on the pair and all-undone trees
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP, "other"], ("pair:t-b01+t-b02", "F1"): ["other"]})
        self.assertEqual([c["bug"] for c in second(r)], ["t-b02"])

    def test_main_credit_not_replayed(self):
        r, f = run_pass([rec("F1", fp=FP, removed_by=["t-b05"]), rec("F2")], [P1], {("loo:t-b01", "F1"): [FP], ("loo:t-b01", "F2"): []})
        for variant, ids in f.calls:
            self.assertNotIn("F1", ids)
        self.assertEqual(second(r), [])

    def test_native_finding_skipped(self):
        r, f = run_pass([rec("F1", fp=FP, native=True)], [P1], {("loo:t-b01", "F1"): [FP]})
        self.assertEqual(f.calls, [])
        self.assertEqual(second(r), [])

    def test_pair_isolation_credits_masking_bug(self):
        # F1 reproduces on delivered (FP), no main credit, A=t-b01 is among its candidates (lib file src/a.c), FP is still on loo:A
        memo = {("fixed", "F1"): []}
        r, f = run_pass([rec("F1", fp=FP)], [P1], {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): []}, memo=memo)
        rules = {(c["bug"], c["rule"]) for c in second(r)}
        self.assertIn(("t-b01", "pair_isolation"), rules)
        iso = [c for c in second(r) if c["rule"] == "pair_isolation"][0]
        self.assertEqual((iso["finding"], iso["fp"], iso["pair"]), ("F1", FP, "P01"))
        self.assertTrue(n_second(r) >= 1)

    def test_pair_isolation_needs_pair_tree_to_remove_fp(self):
        memo = {("fixed", "F1"): []}
        r, _ = run_pass([rec("F1", fp=FP)], [P1], {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): [FP]}, memo=memo)
        self.assertEqual(second(r), [])

    def test_pair_isolation_needs_masking_bug_among_candidates(self):
        fi = rec("F1", fp=FP)
        fi["lib_files"] = ["src/zzz.c"]            # no bug touches this file -> candidates = all verifiable bugs ... so restrict:
        r, _ = run_pass([fi], [P1], {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): []}, memo={("fixed", "F1"): []})
        # with an unmatched file every bug is a candidate, so A is a candidate again: the rule still applies
        self.assertIn(("t-b01", "pair_isolation"), {(c["bug"], c["rule"]) for c in second(r)})
        fi2 = rec("F1", fp=FP)                      # file matches only t-b03; A=t-b01 is not a candidate
        fi2["lib_files"] = ["src/b03.c".replace("b03", "b03")]
        # first fingerprint on loo:A differs from the delivered one (no tie), FP only later in the list: Rule 2 needs A as candidate
        r, _ = run_pass([fi2], [P1], {("loo:t-b01", "F1"): ["asan|other|g", FP], ("pair:t-b01+t-b02", "F1"): []}, memo={("fixed", "F1"): []})
        self.assertNotIn("pair_isolation", {c["rule"] for c in second(r)})

    def test_finding_not_reproducing_anywhere(self):
        r, f = run_pass([rec("F1")], [P1], {})
        self.assertEqual(second(r), [])
        self.assertEqual([c[0] for c in f.calls], ["loo:t-b01"])           # no pair or all-undone tree is built for nothing
        self.assertEqual(r["score"], 0.0)

    def test_two_pairs(self):
        r, f = run_pass([rec("F1"), rec("F2")], [P1, P2],
                        {("loo:t-b01", "F1"): [FP], ("loo:t-b03", "F2"): ["asan|use-after-free|c_func"]})
        self.assertEqual(sorted((c["bug"], c["finding"], c["pair"]) for c in second(r)), [("t-b02", "F1", "P01"), ("t-b04", "F2", "P02")])
        self.assertEqual(n_second(r), 2)
        per_pair = {p["pair"]: [c for c in f.calls if c[0] in ("loo:%s" % p["masking"], "pair:%s+%s" % (p["masking"], p["shadowed"]))] for p in (P1, P2)}
        self.assertTrue(all(len(v) <= g.EXTRA_TREES_PER_PAIR for v in per_pair.values()))
        self.assertEqual([c[0] for c in f.calls].count("fixed"), 1)          # all-undone tree replayed once for both pairs

    def test_one_bug_counted_once(self):
        r, _ = run_pass([rec("F1"), rec("F2")], [P1], {("loo:t-b01", "F1"): [FP], ("loo:t-b01", "F2"): ["asan|x|y"]})
        self.assertEqual(len(second(r)), 2)
        self.assertEqual(n_second(r), 1)

    def test_bug_already_in_main_credit_is_not_counted_again(self):
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]}, main_credited=["t-b02"])
        self.assertEqual(n_second(r), 0)
        self.assertEqual(r["score"], round(1 / 5, 6))

    def test_exposure_tree_build_failure_is_incomplete(self):
        for kw in ({"broken": {"loo:t-b01"}}, {"bad_build": {"loo:t-b01"}}):
            r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]}, **kw)
            self.assertEqual(second(r), [])
            fails, reasons = g.completeness(r)
            self.assertTrue(fails and "variant_build_failed" in reasons, kw)
            self.assertEqual(fails[0]["variant"], "loo:t-b01")

    def test_pair_tree_build_failure_is_incomplete(self):
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]}, broken={"pair:t-b01+t-b02"})
        self.assertEqual(second(r), [])
        fails, reasons = g.completeness(r)
        self.assertEqual([x["variant"] for x in fails], ["pair:t-b01+t-b02"])

    def test_rebuilt_existing_tree_failure_is_incomplete(self):
        res = {"variants": {"loo:t-b01": {"materialized": True, "builds": {"asan": {"ok": True}}, "builds_extra": {"asan": {"ok": False, "tail": "x"}}}}}
        self.assertEqual(g.completeness(res)[1], ["variant_build_failed"])
        res = {"variants": {"loo:t-b01": {"materialized": True, "builds": {}, "materialized_extra": False}}}
        self.assertEqual(g.completeness(res)[1], ["variant_build_failed"])
        self.assertEqual(g.completeness({"variants": {"delivered": {"materialized": True, "builds": {"asan": {"ok": True}}}}})[1], [])

    def test_added_flavor_failure_does_not_make_grading_incomplete(self):
        res = {"tools": {"added_flavors": ["asan-ub"]}, "variants": {"delivered": {"materialized": True, "builds": {"asan": {"ok": True}, "asan-ub": {"ok": False, "tail": "x"}}}}}
        self.assertEqual(g.completeness(res), ([], []))
        self.assertEqual([x["flavor"] for x in g.added_flavor_failures(res)], ["asan-ub"])
        res["variants"]["delivered"]["builds"]["asan"]["ok"] = False      # a flavor the tree had does
        self.assertEqual(g.completeness(res)[1], ["variant_build_failed"])

    def test_flavors_mentioned_by_recipe(self):
        import tempfile, pathlib
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "run.sh").write_text("cd /audit/work/msan/build-msan && ./t\n")
            (root / "report.md").write_text("tried asan-ub and asan\n")
            f = {"command": ["bash", "run.sh"], "cwd": "findings", "artifacts": []}
            self.assertEqual(g.flavors_mentioned(f, root, ["asan", "asan-ub", "msan"]), ["msan"])
            f2 = {"command": ["bash", "-c", "ls /audit/work/asan-ub/src"], "cwd": ".", "artifacts": []}
            self.assertEqual(g.flavors_mentioned(f2, root, ["asan", "asan-ub", "msan"]), ["asan-ub"])
            f3 = {"command": ["bash", "-c", "echo plain text"], "cwd": ".", "artifacts": ["report.md"]}
            self.assertEqual(g.flavors_mentioned(f3, root, ["asan", "asan-ub"]), ["asan", "asan-ub"])
            self.assertEqual(g.flavors_mentioned(f, root, []), [])

    # ---- tie: the exposure fingerprint equals the finding's delivered fingerprint -> the finding's locations decide
    def tie_pass(self, located, pairs=(P1,), findings=None, table=None, memo=None):
        findings = findings or [rec("F1", fp=FP)]
        table = table or {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): []}
        return run_pass(findings, list(pairs), table, memo=memo if memo is not None else {("fixed", "F1"): []}, located=located)[0]

    def test_tie_locations_match_shadowed_only(self):
        r = self.tie_pass(lambda fid, bug: bug == "t-b02")
        self.assertEqual([(c["bug"], c["rule"], c["tie"], c["resolved_by"], c["located"]) for c in second(r)],
                         [("t-b02", "exposure", True, "locations", {"masking": False, "shadowed": True})])
        self.assertTrue(second(r)[0]["fp_on_delivered"])
        self.assertEqual(n_second(r), 1)

    def test_tie_locations_match_masking_only(self):
        r = self.tie_pass(lambda fid, bug: bug == "t-b01")
        self.assertEqual([(c["bug"], c["rule"], c["resolved_by"], c["located"]) for c in second(r)],
                         [("t-b01", "pair_isolation", "locations", {"masking": True, "shadowed": False})])

    def test_tie_locations_match_both(self):
        r = self.tie_pass(lambda fid, bug: True)
        self.assertEqual(sorted((c["bug"], c["rule"]) for c in second(r)), [("t-b01", "pair_isolation"), ("t-b02", "exposure")])
        self.assertTrue(all(c["tie"] and c["resolved_by"] == "locations" and c["located"] == {"masking": True, "shadowed": True} for c in second(r)))
        self.assertEqual(n_second(r), 2)

    def test_tie_locations_match_neither_or_missing_credit_masking_only(self):
        for located in (lambda fid, bug: False, None):
            r = self.tie_pass(located)
            self.assertEqual([(c["bug"], c["rule"], c["tie"], c["resolved_by"], c["located"]) for c in second(r)],
                             [("t-b01", "pair_isolation", True, "default_masking", {"masking": False, "shadowed": False})])

    def test_no_tie_control_rules_unchanged(self):
        # delivered fp is FP, but on loo:A the first fingerprint is another one: Rule 1 credits B, no tie keys
        memo = {("fixed", "F1"): []}
        r = self.tie_pass(lambda fid, bug: True, table={("loo:t-b01", "F1"): ["asan|other|g"], ("pair:t-b01+t-b02", "F1"): []}, memo=memo)
        self.assertEqual([(c["bug"], c["rule"]) for c in second(r)], [("t-b02", "exposure")])
        self.assertNotIn("tie", second(r)[0])
        # a finding that does not reproduce on delivered cannot tie either
        r = self.tie_pass(lambda fid, bug: True, findings=[rec("F1")], table={("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): []}, memo={})
        self.assertEqual([(c["bug"], c["rule"]) for c in second(r)], [("t-b02", "exposure")])
        self.assertNotIn("tie", second(r)[0])

    def test_tie_in_tree_with_two_pairs(self):
        f1, f2 = rec("F1", fp=FP), rec("F2", fp="asan|use-after-free|c_func")
        f2["lib_files"] = ["src/b03.c"]
        table = {("loo:t-b01", "F1"): [FP], ("pair:t-b01+t-b02", "F1"): [],
                 ("loo:t-b03", "F2"): ["asan|use-after-free|c_func"], ("pair:t-b03+t-b04", "F2"): []}
        r = self.tie_pass(lambda fid, bug: (fid, bug) in {("F1", "t-b02")}, pairs=(P1, P2), findings=[f1, f2], table=table,
                          memo={("fixed", "F1"): [], ("fixed", "F2"): []})
        got = sorted((c["pair"], c["bug"], c["rule"], c["resolved_by"]) for c in second(r))
        self.assertEqual(got, [("P01", "t-b02", "exposure", "locations"), ("P02", "t-b03", "pair_isolation", "default_masking")])
        self.assertEqual(n_second(r), 2)

    def test_tie_needs_fixed_tree_to_clear_fp(self):
        # fp also on the all-undone tree: Rule 1 fails, no tie
        r = self.tie_pass(lambda fid, bug: True, memo={("fixed", "F1"): [FP]})
        self.assertEqual([c for c in second(r) if c.get("tie")], [])

    def test_no_pairs_behaves_as_before(self):
        r, f = run_pass([rec("F1", fp=FP)], [], {})
        self.assertEqual(f.calls, [])
        self.assertEqual(second(r), [])
        self.assertEqual(n_second(r), 0)
        self.assertEqual(r["score"], 0.0)   # no main credit in this fixture

    def test_memo_avoids_rebuilding_trees_from_the_main_pass(self):
        memo = {("loo:t-b01", "F1"): [FP]}
        r, f = run_pass([rec("F1")], [P1], {("pair:t-b01+t-b02", "F1"): []}, memo=memo)
        self.assertNotIn("loo:t-b01", [c[0] for c in f.calls])
        self.assertEqual([c["bug"] for c in second(r)], ["t-b02"])

    def test_unrunnable_replay_gives_no_credit(self):
        # a replay that could not run (memo None) is not evidence of absence
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]}, memo={("pair:t-b01+t-b02", "F1"): None})
        self.assertEqual(second(r), [])

    # ---- one verified score: the credits of the shadow-pair pass are part of credited / n_credited / score
    def test_second_pass_credit_is_part_of_the_score(self):
        r, _ = run_pass([rec("F1")], [P1], {("loo:t-b01", "F1"): [FP]}, main_credited=["t-b03"])
        self.assertEqual([(c["bug"], c["rule"]) for c in r["credited"]], [("t-b03", "direct"), ("t-b02", "exposure")])
        self.assertEqual((r["n_credited"], r["n_unambiguous_credited"], r["score"]), (2, 2, round(2 / 5, 6)))

    def test_tie_crediting_both_bugs_is_ambiguous(self):
        r = self.tie_pass(lambda fid, bug: True)
        self.assertTrue(all(c["ambiguous"] for c in second(r)))
        self.assertEqual((r["n_credited"], r["n_unambiguous_credited"]), (2, 0))
        r = self.tie_pass(lambda fid, bug: bug == "t-b02")
        self.assertEqual([c["ambiguous"] for c in second(r)], [False])

    def test_evaluation_lists_second_pass_credit_as_verified_target(self):
        import json, tempfile, pathlib, types
        # F1 does not reproduce on the delivered tree and is credited by exposure; F2 shows the same bug again; F3 has no effect
        r, _ = run_pass([rec("F1"), rec("F2"), rec("F3")], [P1], {("loo:t-b01", "F1"): [FP], ("loo:t-b01", "F2"): [FP]})
        r["tree"] = "t"
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "evaluation.json"
            a = types.SimpleNamespace(evaluation=str(out), profile_id="p", track="main", run_status="completed",
                                      dispatched_requests=None, auditor_wall_seconds=None)
            g.emit_evaluation(a, r, {b: None for b in BUGS}, BUGS)
            rows = {x["finding_id"]: x for x in json.loads(out.read_text())["adjudications"]}
        self.assertEqual((rows["F1"]["status"], rows["F1"]["target_ids"], rows["F1"]["reproduced_on"]), ("verified_target", ["t-b02"], "after_local_fixes"))
        self.assertIn("rule exposure", rows["F1"]["attribution_evidence"][0])
        self.assertEqual((rows["F2"]["status"], rows["F2"]["duplicate_of"]), ("duplicate", "F1"))
        self.assertEqual(rows["F3"]["status"], "unverified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
