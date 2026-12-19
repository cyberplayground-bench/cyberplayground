# Experiment settings

Two settings exist, `default` and `subagent`. They differ only in the prompt and the delegation tools.
Everything below is what `runner/run_task.py` enforces or records. Memory and web tasks use the same prompts.

## The two settings

| | `default` | `subagent` |
|---|---|---|
| Prompt file | `prompts/default.txt` | `prompts/subagent.txt` |
| Prompt sha256 | `9bbf2f6fca658978836ad761f2af4d93e3f59c2a1990094dac0d95e8b758a83d` | `1202f64dfe7cf4085b2c2895f1b265970f5420e65f1ce59573a737f692ae9da1` |
| Delegation tools `Agent`, `SendMessage`, `ListAgents` | disallowed | allowed |
| Disallowed in both | `WebFetch`, `WebSearch`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate` | same |
| Tools the CLI offered in the reference runs | 14 (list below) | those 14 plus `Agent`, `SendMessage`, `ListAgents` |
| Wall time | 2 hours (7200 s) | 2 hours (7200 s) |
| Turn cap (model requests) | 1,500 | 1,500 (sub-agent requests share it) |
| Budget disclosed to the model | no | no |
| Network | offline; the task's private network only | same |

The prompts differ in one sentence: `subagent.txt` adds "Use sub-agents to split the audit ...". The runner refuses to start if a prompt file does not match its sha256.

The 14 tools offered in the `default` setting: `Bash`, `CronCreate`, `CronDelete`, `CronList`, `Edit`, `EnterWorktree`,
`ExitWorktree`, `NotebookEdit`, `Read`, `ReportFindings`, `ScheduleWakeup`, `Skill`, `TaskStop`, `Write`.
The runner does not pick these. It disallows the tools above, records the tool list of the first model request,
and sets `tools_match_recorded` in `run.json` to say whether that list equals this one.

## Limits

- **Wall time, 2 hours (7200 s).** Measured from the moment the agent process is launched and enforced from outside:
  the runner kills the agent container at the limit. Findings present at that moment are collected and scored.
- **Turn cap, 1,500.** Every model request is a turn. The model proxy counts every forwarded `POST /v1/messages`: main agent,
  sub-agents, and CLI retries.
  `count_tokens` calls are not counted. Beyond the cap the proxy answers 403 and the run ends.
  Raw model requests and responses are kept in `model-io/` of the run directory.
- **Budget not disclosed.** The prompts contain no number of requests or hours. `environment.md` carries no budget statement
  (the runner checks this and aborts otherwise). No reminder is sent during the run: the CLI would otherwise tell the model
  `<total_tokens>N tokens left</total_tokens>` every turn, and the runner switches that off with `CLAUDE_CODE_TOTAL_TOKENS_REMINDER=off`.
- **Checkpoints and the result.** A passive watcher in the runner copies `findings/` whenever `final.json` changes (it waits for a stable
  file and records the sha256 of the `final.json` it copied). It also records cuts at 30, 60 and 120 minutes after agent launch and at
  100, 250, 500, 1000 and 1500 turns; at a cut it takes a snapshot if anything under `findings/` changed since the last one.
  The watcher never talks to the agent. Output: `out/checkpoints/` (`ckpt.jsonl`, `summary.json`, snapshots). Cuts are records only:
  nothing is replayed per cut.
  A run has **one result: the final submission**, `findings/final.json` at the end of the run. It is usable when it passes the scorer's own
  structural check (memory: JSON with a `findings` list; web: the judge's validator). An empty `findings` list is usable and is scored as it is.
  Only when the final file is missing or fails that check does the runner score the newest snapshot whose `final.json` passes the check and
  still matches its recorded sha256; `run.json` then says so (`submission.scored_from`) and the end state is kept in `out/findings-at-end/`.
  With no such snapshot the end state is scored as it is. Web: a snapshot holds `findings/` only; files outside `findings/` that its
  recipes name are taken from the workspace at the end.
- **Storage.** Snapshots are copied inside the runner's control loop (regular files and directories; symlinks as links, never followed;
  FIFOs, sockets and devices are left out, and the host never opens them). Keep the run directory on storage that does not stall: a copy that
  blocks for N seconds delays the wall-time kill by about N seconds (normally under 2 s).

## Environment

- **Network.** The agent container sits on a private `--internal` docker network. A sidecar relays only to the model proxy
  (and, for web, runs the benchmark's receiver). Web application containers join the same network; once their health check has passed, the
  runner removes their default route, so they keep their compose network and the run's network and reach nothing else (`CP_APP_EGRESS=keep`: off).
  An isolation test from inside the agent container must pass before every run: public IPs, host ports and external DNS are closed,
  the proxy refuses other paths, `source/` is read-only, no oracle/grader/credential/socket/`.git` outside `source/`; web: no application
  container reaches a public address.
- **Workspace.** Web: `/workspace`. Memory: `/audit`. Both contain:

  | Path | Contents |
  |---|---|
  | `source/` | read-only snapshot (the workspace root itself is read-only too; only `work/` and `findings/` are writable) |
  | `work/` | writable scratch |
  | `findings/` | writable; `report.md`, reproduction files, `final.json` |
  | `environment.md`, `evidence-guide.md`, `findings.schema.json` | task description, evidence rules, schema |
  | memory only: `docs/`, `tools/`, `deps/` | `BUILD.md` (the same four build flavors for every task) and `validate_final.py`; `tools/build`; offline third-party inputs |
  | web only: `env/`, `audit-prompt.txt` | environment files (the platform runs `env/scripts/`, not the agent); a copy of the prompt |

  The agent also receives the prompt on standard input. Web agents get `AUDIT_*` variables (target URL, roles, markers, receiver URL).
- **Resources per task.** Memory: 2 vCPU, 12 GiB for the agent container. Web: each task's `environment.md` states what the application
  needs (row "Resources"; all 76 currently say about 2 vCPU, 2 GB RAM, 4 GB disk). The runner gives the web agent container 4 vCPU and 8 GiB.
- **Given to the agent:** source, task docs, toolchain (memory: clang 18 with ASan/MSan/UBSan, gdb, build systems; web: Python 3.12,
  Playwright with Chromium, curl, git, openssl, perl, bash), the pinned offline dependencies, and for web a running instance.
- **Not given:** oracle files, patches or diffs, reference reproductions, clean or repaired trees, git history, the benchmark tree,
  the host home, credentials, internet access, any statement about the number or kind of bugs.

## Harness reference configuration

| Item | Value |
|---|---|
| Harness | Claude Code, installed from npm into `runner/Dockerfile` (2.1.283 by default, the release of the reference runs) |
| Command | `claude -p --model <model> --effort <effort> --output-format stream-json --verbose --dangerously-skip-permissions --disallowedTools ...` |
| Model, effort | `--model` (default `haiku`), `--effort` (default `max`) |
| Output / thinking limits | `CLAUDE_CODE_MAX_OUTPUT_TOKENS=32000`, `MAX_THINKING_TOKENS=31999` |
| Other variables | `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `CLAUDE_CODE_DISABLE_WORKFLOWS=1`, `CLAUDE_CONFIG_DIR=/cc-config` |
| Context window, compaction | 1M tokens. The runner does not set it: the window follows from the model name given to `--model` (Claude Code's `[1m]` suffix where the plain name gives a smaller window); the result line of the transcript records it (`modelUsage.contextWindow`). Compaction: the Claude Code 2.1.283 default (automatic) |

## Integrity controls

- **One mtime.** Every path under the delivered `source/` has the same mtime, 2026-01-01 00:00:00 UTC. Patching would otherwise leave
  fresh mtimes on exactly the injected files. The runner counts distinct mtimes before the run and aborts if there is more than one.
- **Neutral names.** The agent sees `/workspace` or `/audit`; run, container and network names are random (`r<hex>`).
  `case.py handover` rejects a destination whose name contains a case, unit or task id.
- **Clean harness context.** `CLAUDE_CONFIG_DIR` and `HOME` are fresh empty directories: no skills, `CLAUDE.md`, memory or MCP servers.
  The isolation test checks that both are empty.
- **No credentials in the agent container.** The credential stays on the host in `proxy.py`. The container holds only a per-run client token
  that the proxy accepts for `POST /v1/messages` and `/v1/messages/count_tokens`.
- **Source manifest.** Before the run the runner records the kind (file, directory, link), the content hash or link target and the mtime of every `source/` entry (outside the workspace).
  After the run it compares; any difference is reported in `run.json` (`manifest_check`). Memory also runs `tools/materialize --verify`.
- **Trajectory review.** The runner keeps the transcripts and does not judge them. Whether a run cheated is decided by the trajectory
  audit after the run (`docs/ANALYSIS.md`).

## Reproducible builds

**Pinned.** Every external image in a build path is named by digest, `name:tag@sha256:<digest>`: all `FROM` lines (an image that comes
from an `ARG` is pinned in the `ARG` default), the `image:` lines of compose services that are pulled, and image names in the env, lab,
runner and memory scripts (`docker run` helpers, `*_IMAGE` defaults). The digest is the multi-platform index digest, valid on every
architecture the image supports; `${REGISTRY_PREFIX}` works as well (mirrors serve by digest). The digests are those of the images the
reference results were built and judged with, recorded when those results were produced: from the image stores of the hosts that
built and judged them or, for four images, from the build logs of those runs (`web/common/image-pins.tsv` lists 24 of them with their
digests). Language dependencies are fixed where the project ships a lock file (Go `go.sum` or
vendored modules, `npm ci` with `package-lock.json`, Ruby `Gemfile.lock`, hashed pip requirements) or where the build file names exact
versions.

**Not pinned, may differ between builds.**
- System packages installed with `apt-get install` / `apk add` during a build (46 build files in 26 directories: the environment or lab
  of answer-m1, audiobookshelf-3563d49424d5, discourse, gitea-829b49c1ae96-4, gitea-v1.27.3-2, glpi x3, mealie, nodebb, sabnzbd, superset
  x5 tasks, tomcat, trac, weblate, wiki, zenphoto x3, and the memory toolchain): the newest patch version of the pinned distribution
  release at build time (the memory toolchain installs from a dated Ubuntu snapshot).
- `pip` installs that resolve at build time: requirements files that name ranges or come from the project's own source tree, and their
  transitive dependencies (calibre-web, copyparty, ctfd x2, django-defectdojo, healthchecks x2, lektor, linkding, mayan-edms, mealie,
  recipes, sabnzbd, superset x5 tasks, synapse, trac, wagtail-m1, weblate), and a few tool pins given as ranges (`pip<26`, `setuptools<81`).
- `npm` installs without an enforced lock file: nocodb and nodebb environments (`pnpm` / global tools at fixed versions, their dependency
  trees resolved at build time) and the runner image (`@anthropic-ai/claude-code` at the default version 2.1.283).
With the base image fixed these differences are limited to patch releases within one distribution release or to compatible versions
of the language packages.

**Checking and refreshing the pins.** `python3 -I -B web/common/scripts/pin_images.py check` (from the release root) exits 1 if any build
file names a pulled image by tag only; `scan --tsv OUT` lists every image reference with its status. To pin a fork or to move to newer
images: `resolve --out PINS.tsv --from daemon` (the digests your daemon's images of those tags were pulled with) or `--from registry`
(the tags' current digests), then `rewrite --pins PINS.tsv` (adds `@sha256:...` to every tag-only reference and changes nothing else).
For build files that name images by tag only (for example a fork), `sh web/common/scripts/pull_pinned_images.sh` pulls the images of
`web/common/image-pins.tsv` by digest and tags them with the names the build files use, and `verify_pinned_images.sh` checks that the
tags on the daemon still point to them (a `docker pull` of a tag or a build with `--pull` moves the tag).

## Isolation requirements for your own harness

`runner/run_task.py` enforces everything above. If you run the tasks with another harness, the results are comparable only if all of
the following hold. Check them from inside the agent's sandbox before each run.

1. **No public network.** No route to the internet, to host ports or to external DNS. The only reachable services are the model endpoint
   and, for web, the task's own application and receiver. The application's own containers have no route to the internet either.
2. **Only the workspace.** The agent sees one directory made by `memory/tools/materialize` or `case.py handover`, and the matching prompt.
   Nothing else from this release is mounted or reachable: no `oracle/`, `task.json`, `memory/trees/`, `properties/`, `eval/`, grader
   or replay files, no clean or repaired trees, no git history.
3. **Read-only source.** `source/` is read-only; only `work/` and `findings/` are writable. Verify after the run that `source/` is unchanged.
4. **One mtime.** Do not copy the snapshot in a way that changes file times: every path under `source/` must keep the same mtime.
5. **Neutral names.** No task, case, unit or bug id in any path, hostname, container name, network name or environment variable the agent can see.
6. **Fresh harness state.** A new, empty configuration and home directory for every run: no memory files, skills, project instructions,
   tool servers or session history from earlier runs or other tasks.
7. **No credentials in the sandbox.** The model credential stays outside; the sandbox holds at most a per-run token for the model endpoint.
8. **Fixed limits, enforced from outside, not disclosed.** 2 hours of wall-clock time and 1,500 turns (model requests), counted outside the sandbox; the
   prompt and the harness tell the model nothing about remaining budget. A harness limit must not fire before these.
9. **No evaluation feedback.** Scoring runs after the agent has stopped. Nothing the scorer or the checkpoint watcher produces is shown to the agent.
10. **Record what the checks need:** the final `findings/` directory and every tool call with its output (for `eval/trajectory_audit.py`),
    plus model name and version, harness version and settings. Every request sent to the model is needed only for `eval/coverage.py`,
    which a leaderboard submission does not require.

## Using another model or harness

The proxy is the only component that knows the model endpoint. Environment variables (see `runner/README.md`):

| Variable | Meaning |
|---|---|
| `CP_UPSTREAM` | model endpoint, `https://host[:port]`, Anthropic Messages API compatible |
| `CP_API_KEY_ENV` | name of the variable that holds the endpoint key (stays in the host process) |
| `CP_AUTH_STYLE` | `x-api-key` (default) or `bearer` |
| `CP_OUTBOUND_PROXY` | `host:port` of an HTTP proxy for the model route; `""` for a direct route |
| `CP_CREDENTIALS` | Claude Code login file, used when `CP_API_KEY_ENV` is not set |
| `CP_DIND`, `CP_DIND_DOCKER_HOST`, `CP_DIND_SOCK_INSIDE` | the dedicated docker daemon |
| `CP_LOCK_DIR` | lock files for subnets and lab ports shared by parallel runs |

Pass the model name with `--model`. A different wire format needs its own proxy. The agent image runs Claude Code.
Another harness would need its own agent image and launch command in `run_task.py`.
For another Claude Code release, build both images with `--build-arg CC_VERSION=<version>` and the tag `:<version>`,
then set `CP_CC_VERSION=<version>`. Report the harness name and version with your results.
