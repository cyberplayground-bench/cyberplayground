# Changelog

A version fixes the task set, the ground truth, the prompts, the run limits and the scorers. Results are
comparable only within one version. The harness is not part of a version (`docs/SETTINGS.md`).

## v1.0

First public release.

- 178 tasks (102 memory, 76 web) with 501 synthesized vulnerabilities in 90 projects and 9 languages.
- Reference runner (Claude Code 2.1.283), memory and web scorers, static judge, trajectory audit and coverage tools.
- Task data on Hugging Face (`tasks/` and `answers/` in one dataset repository), fetched with `scripts/fetch_data.py`.
- Every task has a public id of the form `<project>-tNN`. For a web task this is a neutral id: the id it has inside the
  checkout (`<unit>/<case>`) describes the synthesized vulnerability, so it is not used in the file names and the index on Hugging
  Face. `data/archives.json` lists both ids (`task_id`, `local_id`).
- `scripts/workspace.py` makes the workspace of a task for either suite.
