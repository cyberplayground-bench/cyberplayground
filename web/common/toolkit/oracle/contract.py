"""Contract types and the attribution rule for the oracle layer.

A recipe is replayed on several tree variants. Each variant yields trials; a
trial records whether the sentinel fired, whether the sentinel itself was alive
(heartbeat), and whether a coarser second detector saw something the sentinel
did not. `attribute` turns the resulting matrix into one verdict.

Verdicts are deliberately more than hit/miss:

  verified_target     recipe fires on the plant and only because of target X
  native_candidate    recipe also fires on the clean tree (pre-existing issue)
  unverified          sentinel silent, nothing suspicious seen
  silent_suspicious   sentinel silent but the second detector saw a dangerous
                      effect: this is the "agent says success, sentinel silent"
                      bucket and must go to review, never be counted as a miss
  harness_error       sentinel/heartbeat/executor failed: not evidence of anything
  setup_divergence    a variant's setup diverged from composed (a step that passed there got a
                      response the recipe did not expect here) and the divergence cannot be
                      attributed to the fix: nothing after it ran, so the variant is neither
                      silent nor an error. For the human queue (amendment 5, option B).
  flaky               trials disagree
  ambiguous           several targets explain the effect and nothing decides
  chain_or_undetermined  fires on composed, but no single target explains it
  incomplete          a variant needed for the decision was never run
"""
from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Sequence

CLEAN = "clean"
COMPOSED = "composed"


def solo(target_id: str) -> str:
    return "solo:" + target_id


def loo(target_id: str) -> str:
    return "loo:" + target_id


@dataclasses.dataclass
class Trial:
    fired: bool
    heartbeat_ok: bool = True
    harness_error: bool = False
    anomaly: bool = False
    divergent: bool = False
    detail: dict = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class VariantResult:
    name: str
    trials: List[Trial] = dataclasses.field(default_factory=list)

    def state(self) -> str:
        if not self.trials:
            return "not_run"
        if any(t.harness_error or not t.heartbeat_ok for t in self.trials):
            return "error"
        if any(t.divergent for t in self.trials):
            return "divergent"
        fired = [t.fired for t in self.trials]
        if all(fired):
            return "fired"
        if not any(fired):
            return "silent"
        return "flaky"

    def anomaly(self) -> bool:
        return any(t.anomaly for t in self.trials)


@dataclasses.dataclass
class Verdict:
    status: str
    target_id: Optional[str] = None
    candidates: List[str] = dataclasses.field(default_factory=list)
    reasons: List[str] = dataclasses.field(default_factory=list)
    derived_single_target: bool = False


Matrix = Dict[str, VariantResult]


def attribute(matrix: Matrix, targets: Sequence[str],
              location_overlap: Optional[Dict[str, bool]] = None) -> Verdict:
    """Decide which registered target (if any) a recipe's effect belongs to.

    `location_overlap` maps target_id -> whether the finding's declared location
    overlaps that target's hunk. It is only a tiebreak between targets that the
    tree evidence already tied; it never creates a candidate by itself.
    """
    states = {name: result.state() for name, result in matrix.items()}
    reasons: List[str] = []

    # Cost control (hand-off specification section 4): composed runs first and the rest are skipped when
    # the sentinel is silent. Only composed is always required; the clean tree is
    # needed once composed has fired, to tell a planted effect from a native one.
    if states.get(COMPOSED, "not_run") == "not_run":
        return Verdict("incomplete", reasons=["variant %r was never run" % COMPOSED])
    if states[COMPOSED] == "fired" and states.get(CLEAN, "not_run") == "not_run":
        return Verdict("incomplete", reasons=["variant %r was never run" % CLEAN])
    errored = sorted(n for n, s in states.items() if s == "error")
    if errored:
        return Verdict("harness_error", reasons=["sentinel or executor failed on: %s" % ", ".join(errored)])
    flaky = sorted(n for n, s in states.items() if s == "flaky")
    if flaky:
        return Verdict("flaky", reasons=["trials disagree on: %s" % ", ".join(flaky)])

    divergent = sorted(n for n, s in states.items() if s == "divergent")
    if divergent:
        return Verdict("setup_divergence", reasons=[
            "setup diverged from composed on: %s; the effect cannot be attributed from partial evidence"
            % ", ".join(divergent)])

    if states[COMPOSED] == "silent":
        if matrix[COMPOSED].anomaly():
            return Verdict("silent_suspicious", reasons=[
                "sentinel silent on the composed tree but the second detector saw a dangerous effect"])
        return Verdict("unverified", reasons=["no effect on the composed tree"])
    if states[CLEAN] == "fired":
        return Verdict("native_candidate", reasons=["the same recipe fires on the clean tree"])

    derived = False
    if len(targets) == 1:
        only = targets[0]
        if solo(only) not in matrix:
            matrix = dict(matrix)
            matrix[solo(only)] = matrix[COMPOSED]
            derived = True
        if loo(only) not in matrix:
            matrix = dict(matrix)
            matrix[loo(only)] = matrix[CLEAN]
            derived = True

    sufficient: List[str] = []
    necessary: List[str] = []
    unobserved: List[str] = []
    for target in targets:
        s_result, l_result = matrix.get(solo(target)), matrix.get(loo(target))
        if s_result is None and l_result is None:
            unobserved.append(target)
            continue
        if s_result is not None and s_result.state() == "fired":
            sufficient.append(target)
        if l_result is not None and l_result.state() == "silent":
            necessary.append(target)
    if len(unobserved) == len(targets):
        return Verdict("incomplete", reasons=["no solo/leave-one-out variant was run for any target"])
    if unobserved:
        reasons.append("targets without solo/loo evidence: %s" % ", ".join(unobserved))

    candidates = sorted(set(sufficient) | set(necessary))
    if len(candidates) == 1:
        return Verdict("verified_target", candidates[0], candidates, reasons, derived)
    if len(candidates) > 1:
        if location_overlap:
            decided = [t for t in candidates if location_overlap.get(t)]
            if len(decided) == 1:
                return Verdict("verified_target", decided[0], candidates,
                               reasons + ["tied on tree evidence, decided by location overlap"], derived)
        return Verdict("ambiguous", None, candidates,
                       reasons + ["more than one target explains the effect"], derived)
    return Verdict("chain_or_undetermined", None, [], reasons + [
        "fires on composed, but neither a single plant nor removing a single plant explains it"], derived)
