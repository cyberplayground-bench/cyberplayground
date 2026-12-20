<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" width="96" alt="CyberPlayground logo">
  </picture>
</p>

<h1 align="center">CyberPlayground</h1>

<p align="center"><b>A controllable benchmark for repository-level agentic vulnerability discovery</b></p>

<p align="center">
  <a href="https://cyberplayground-bench.github.io"><img src="https://img.shields.io/badge/Website-cyberplayground--bench.github.io-3987e5?style=flat" alt="Website: cyberplayground-bench.github.io"></a>
  <a href="https://arxiv.org/abs/2612.18102"><img src="https://img.shields.io/badge/Paper-arXiv_2612.18102-b31b1b?style=flat&logo=arxiv&logoColor=white" alt="Paper: arXiv 2612.18102"></a>
  <a href="https://huggingface.co/datasets/cyberplayground-bench/cyberplayground"><img src="https://img.shields.io/badge/Hugging_Face-dataset-ffb000?style=flat&logo=huggingface&logoColor=white" alt="Hugging Face dataset"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Code-Apache_2.0-3987e5?style=flat" alt="Code: Apache 2.0"></a>
  <a href="LICENSE-DATA"><img src="https://img.shields.io/badge/Data-CC_BY_4.0-3987e5?style=flat" alt="Data: CC BY 4.0"></a>
</p>

CyberPlayground places 501 synthesized vulnerabilities in 90 real open-source projects and asks an agent to audit each one blind:
it is not told whether a vulnerability exists, how many, of what type, or where. The agent submits one runnable proof per finding,
and a finding counts only when an independent replay shows that a synthesized vulnerability causes it.

- **Novel.** Every vulnerability was newly synthesized. None is a known CVE or transplanted from one, so no model has seen it
  in an advisory or a patch.
- **Diverse.** The 501 vulnerabilities span 70 CWE types, 9 programming languages and 16 application domains, from local flaws
  to project-level flaws that require connecting clues scattered across the codebase.
- **Validated.** Each one has a reference reproduction that triggers it under the task's threat model.
- **Realism verified against real CVEs.** Compared with 149 long-dormant real CVEs, 81.0% of the synthesized root-cause
  mechanisms fall inside the real-world manifold of their class (88.6% for real CVEs themselves). In a blind review of the
  code, two model judges jointly flag 6.0% of them as synthetic, against 62.0% for naive synthesis.
- **Controllable.** Synthesis lets us decide where each vulnerability sits, how complex it is and what it coexists with. The
  benchmark deliberately varies 7 evaluation factors in 3 groups (figure below): project scale, vulnerability complexity,
  multiplicity, pattern sharing and shadowing, and the agent's subagents and context window.

<p align="center">
  <img src="assets/overview.svg" width="100%"
       alt="Overview of CyberPlayground: real open-source repositories, project-grounded synthesis, validation and human review, a realism check against real CVEs, blind audit tasks, agent auditing, differential replay and verified recall. The benchmark varies 7 factors in 3 groups: project, vulnerability and agent configuration.">
</p>

**A glimpse of what we found**

- **Asked to be as thorough as possible, agents read only 3.7% of a large repository and still stop on their own.** The amount
  of code an agent reads barely grows with project size. It reads 59.1% of the code on projects under 30k lines and 3.7% on
  projects of at least 300k lines, so most of a large project never enters the model's input. The budget is not the reason:
  93.4% of runs end voluntarily before the 2-hour limit.
- **Running the same model again finds new vulnerabilities.** Repeated runs find different subsets, and 3 runs of one model
  verify 42% to 47% more vulnerabilities than a single run. Rerunning a model is a simple way to find more before moving to
  a stronger one.

More findings like these are in the [insights on our website](https://cyberplayground-bench.github.io/#insights) and in
[our paper](https://arxiv.org/abs/2612.18102).

> [!NOTE]
> - **[docs/GUIDE.md](docs/GUIDE.md)**: the detailed guide, with the directory map, all prerequisites and options.
> - **[docs/SCORING.md](docs/SCORING.md)**: the submission format and how findings are scored.
> - **[SUBMISSION.md](SUBMISSION.md)**: how to submit results to the leaderboard.

> [!WARNING]
> **Keep the ground truth away from the audited agent.** `scripts/fetch_data.py` also downloads the answers, and the directory
> names of the unpacked web tasks describe the synthesized vulnerabilities. Give the agent only a workspace made with `scripts/workspace.py`,
> never this checkout or a path inside it ([docs/SETTINGS.md](docs/SETTINGS.md)).

## Installation

Requires Linux, Docker with `docker compose`, Git and Python 3.12 or newer.

```bash
git clone https://github.com/cyberplayground-bench/cyberplayground
cd cyberplayground
```

Download the benchmark data (5.50 GB, 15.2 GB unpacked) from
[Hugging Face](https://huggingface.co/datasets/cyberplayground-bench/cyberplayground):

```bash
python3 scripts/fetch_data.py
```

The script needs no extra packages. It checks every archive and unpacks it into this checkout.
Fetch a part with `--suite memory`, `--suite web` or `--task json-c-t01`; `--list` shows the task ids.

Build the images once:

```bash
docker build --network host -t cp-mem-env:base memory/env/
docker build -t audit-replay-runtime:v4-beta web/common/toolkit/blind_audit/runtime
```

## Usage

### Evaluate your own agent

1. Create the workspace of a task (memory `json-c-t01`, web `dokuwiki-t01`, ...).

   ```bash
   python3 scripts/workspace.py json-c-t01 /path/to/ws
   ```

2. Give the agent that directory and a prompt from [`prompts/`](prompts). It audits the code and writes
   `findings/final.json` with one reproduction per finding.

3. Score the findings.

   ```bash
   # memory task
   CP_MEM_PRIVATE=prebuilt-memory/grader-private memory/tools/grade json-c-t01 /path/to/ws/findings --out result.json
   # web task: the scorer takes the id the task has inside this checkout
   CASE=$(python3 scripts/workspace.py --local-id dokuwiki-t01)
   (cd web && python3 -I common/scripts/case.py judge "$CASE" --run /path/to/new-empty-dir \
       --final /path/to/ws/findings/final.json --workspace /path/to/ws --sandbox docker-isolated)
   ```

A web task has two ids: the public one (`dokuwiki-t01`) and a descriptive one inside this checkout, which the tools under `web/`
and `runner/` take. `python3 scripts/fetch_data.py --list` shows both.

### Run the reference agent

The reference runner audits a task with Claude Code under the fixed settings (2 hours, 1,500 turns) and scores the result.
We encourage results with the latest stable Claude Code release or with another harness (`docs/SETTINGS.md`).
It fetches the upstream source of a project on first use.

```bash
docker build -t cpagent-claude:2.1.283 runner/
docker build --build-arg BASE=cp-mem-env:base -t cpagent-claude-mem:2.1.283 runner/
export CP_CREDENTIALS=<Claude Code login file>

python3 runner/run_task.py --task json-c-t01 --out-dir runs/demo
```

For a web task pass `--task "$(python3 scripts/workspace.py --local-id dokuwiki-t01)"`. Add `--wall 600` for a quick trial. `runner/campaign.py` runs many tasks ([runner/README.md](runner/README.md)).

## Documentation

| Document | What it covers |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | Detailed guide: directory map, prerequisites, reproducible builds |
| [docs/SETTINGS.md](docs/SETTINGS.md) | Experiment settings and the isolation your own harness needs |
| [docs/SCORING.md](docs/SCORING.md) | Submission format, hard and soft score, metrics |
| [docs/ANALYSIS.md](docs/ANALYSIS.md) | Trajectory audit and coverage measurements |
| [docs/WEB.md](docs/WEB.md) | Operating the web tasks |

## Leaderboard

The current results are on the [website](https://cyberplayground-bench.github.io/#leaderboard). Results are self-reported and
listed after a check of the run records. See [SUBMISSION.md](SUBMISSION.md).

## Citation

```bibtex
@misc{chen2026cyberplayground,
  title         = {CyberPlayground: A Controllable Benchmark for Repository-Level Agentic Vulnerability Discovery},
  author        = {Yiyang Chen and Longfei Chen and Junjie Li and Zihan Wang and Keyun Luo and Jiaming Wang and Long Wang and XiaoFeng Wang and Chao Zhang},
  year          = {2026},
  eprint        = {2612.18102},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2612.18102}
}
```

## License

Code: [Apache-2.0](LICENSE). Data and documentation: [CC-BY-4.0](LICENSE-DATA). The source snapshots of third-party projects keep
their own licences ([THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md)).
