# Analysis tools

Run after a run has finished and has been scored. Python >= 3.12, standard library only; call them with `python3 -I -B` from the release root.

| Tool | What it gives | Documentation |
|---|---|---|
| `static_judge.py` | soft score: which synthesized vulnerabilities a submission identifies (static hit), judged by a model | `docs/SCORING.md`, "Static hit (soft score)" |
| `trajectory_audit.py` | independent audit of a run's trajectory: `clean`, `suspicious` or `confirmed` | `docs/ANALYSIS.md`, "Trajectory audit" |
| `coverage.py` | code coverage and bug-site coverage from the recorded model inputs | `docs/ANALYSIS.md`, "Code coverage and bug-site coverage" |

`llm.py` gives the first two tools access to a model. The benchmark prescribes none: set `CP_JUDGE_MODEL` to the name you will report and either
`CP_JUDGE_CMD` (a command that reads `{"system", "prompt", "model"}` as JSON on stdin and prints the answer) or `CP_JUDGE_URL` with
`CP_JUDGE_KEY_ENV` (an Anthropic-Messages-compatible endpoint; the key goes in the `x-api-key` header, or as `Authorization: Bearer`
with `CP_JUDGE_AUTH=bearer`). The judge's answer is read as the first JSON object in it that parses; an answer without one is retried
and finally recorded as a judge error. `prompts/` holds the prompt files and `SHA256SUMS`: the tools compare each prompt with it, warn on
stderr when it differs, and every output records the model name and the sha256 of the prompt it used (`static_judge.py` also
`judge_prompt_matches_sha256sums`). `coverage.py` stops with exit status 2 when its inputs are missing (no source files, no request
bodies) and reports values it cannot know as `null`, never 0. `coverage_data.json` holds the language syntax and first-party path rules
for `coverage.py`.

These tools read ground truth (`properties/`) and their outputs contain it. Never run them where an audited agent can see them.
