# Submitting results to the leaderboard

Results are self-reported: you run the benchmark on your own machines and send us the scores together with the findings and the
score reports of every run. We check them, re-score a sample, and list the result. Scores without these records are not listed.

Read `docs/SETTINGS.md` and `docs/SCORING.md` first. This page only says what a submission must contain.

## Conditions

1. **Benchmark version.** State the version (`CHANGELOG.md`). Use the task data with the checksums of `data/archives.json` and the
   prompts with the checksums of `prompts/SHA256SUMS`, unchanged.
2. **Setting.** `default`, `subagent`, or a setting of your own. `default` and `subagent` cap each run at 2 hours of wall-clock time
   and 1,500 turns (every model request counts as a turn), enforced from outside and not disclosed to the model. The reference runner
   (`runner/run_task.py`) enforces all of this. For a setting of your own, attach a document that describes it and says what differs
   from `default`. With another harness, all ten points of "Isolation requirements for your own harness" in `docs/SETTINGS.md` must
   hold; say how you checked them.
3. **All tasks of a suite.** A result covers all 102 memory tasks, all 76 web tasks, or all 178. Results on a subset are not listed.
4. **One result per run.** Each run is scored once on its final submission. Only an infrastructure failure is re-run, and the old
   record is kept. A refusal, an early stop or an empty submission is a result.
5. **No ground truth in reach.** The ground truth of this benchmark is public. State that the audited model and harness had no
   network access and no copy of it during the run, and state the model's training cutoff if you know it.

## What to send

**1. A summary** (`submission.json`):

| Field | Content |
|---|---|
| `benchmark_version` | for example `v1.0` |
| `model` | name and exact version as requested and as served |
| `harness` | name and version (for example `Claude Code 2.1.283`), and whether it is the reference runner |
| `setting` | `default`, `subagent`, or the name of your own setting (attach the document that describes it) |
| `suite` | `memory`, `web` or `all` |
| `verified_recall` | hard score, micro-averaged, per suite and overall |
| `static_hit_rate` | soft score, per suite and overall, and the judge model used (`eval/static_judge.py`); required for web |
| `runs_counted_as_zero` | run ids that count as 0 after the trajectory audit (verdict `confirmed`), with the verdicts |
| `infrastructure_reruns` | run ids that were re-run, with the reason |
| `usage` | model requests and tokens in total; cost if known (a value you cannot obtain is `null`, never 0) |
| `contact` | name, affiliation, e-mail |

The two scores are never merged, and native findings are not part of recall (`docs/SCORING.md`, "Metrics").

**2. The records of every run.** These are small. With the reference runner: `results.jsonl` and, for each run, `runs/<run id>/`
with `run.json`, `ledger.jsonl`, `findings/` and `scorer/` (`runner/README.md`, "Output"). With another harness: the final
`findings/` directory and the scorer's reports of every run, the model name and version, the harness version and settings, and the
wall time and the number of turns of each run.

You do not need to send `transcript/`, `out/checkpoints/` or the raw model traffic in `model-io/` (with `--no-model-io` the runner
does not keep it). Keep the transcripts, or with another harness the record of every tool call with its output: we may ask for
those of a sample of runs.

**3. The trajectory audit** of every run (`eval/trajectory_audit.py`, `docs/ANALYSIS.md`): the audit reports and the judge model used.
Runs with the verdict `confirmed` count as 0 in the aggregates (verified bugs and static hits; their bugs stay in the
denominators) and are listed.

## How to send it

Put the summary and the records where we can download them (a Hugging Face dataset repository works well; it may be private with
access for us) and send us an e-mail with the link and the summary. The address is on the
[website](https://cyberplayground-bench.github.io/#contact). Issues in this repository are for bugs in the code or the data, not for
submissions.

## What we do with it

We check that the records are complete and consistent with the reported scores and re-score a sample of runs with the public
scorers. We may ask questions, ask for missing records, or ask for the transcripts of a sample of runs to audit them ourselves.
The leaderboard marks every entry as self-reported and links its records unless you ask us not to publish them. If a later check
finds a problem, the entry is corrected or removed, and the change is noted.
