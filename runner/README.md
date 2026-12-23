# Reference runner: Claude Code as the audited agent (web and memory tasks)

Runs tasks under the fixed settings (2 h wall, 1,500-turn cap, budget not disclosed, passive checkpoints, offline), scores them and keeps the transcript.
Python 3.12+ (stdlib only) on the host; every container runs in the docker daemon your `DOCKER_HOST` points to (an ordinary local daemon is fine).
Files: `run_task.py` (one task), `campaign.py` (many tasks, resumable), `proxy.py` (model proxy), `watch.py` (limits, checkpoints), `fwd.py`, `Dockerfile`.

## Prerequisites
- Linux, `docker` (with `docker compose`) on this machine, `python3` >= 3.12, `git`, `curl`. A user that may use docker; run all commands from the release root.
- A model credential: the Claude Code login file (`CP_CREDENTIALS`, default `~/.claude/.credentials.json`; read per request, never refreshed here) or an API key
  in an environment variable (`CP_API_KEY_ENV`, see "Other endpoints"). If the model endpoint needs an HTTP proxy: `CP_OUTBOUND_PROXY=host:port`
  (with credentials: `CP_OUTBOUND_PROXY_URL=http://user:pass@host:port`, read from the environment only). There is no default proxy.
- The images, built once in the daemon (`NPM_REGISTRY` build arg selects an npm mirror; Claude Code defaults to 2.1.283):
  ```sh
  docker build --network host -t cp-mem-env:base memory/env/                     # memory toolchain (behind a proxy add --build-arg HTTP_PROXY=... HTTPS_PROXY=...)
  docker build -t audit-replay-runtime:v4-beta web/common/toolkit/blind_audit/runtime
  docker build -t cpagent-claude:2.1.283 runner/                                 # web agent image
  docker build --build-arg BASE=cp-mem-env:base -t cpagent-claude-mem:2.1.283 runner/   # memory agent image
  ```
- Memory: the runner re-creates every workspace with `memory/tools/materialize` (it does not read the unpacked `prebuilt-memory/`), so sources are
  fetched on first use (`CP_MEM_PROXY`, cache in `CP_MEM_CACHE`; see `memory/README.md`). Grading follows `CP_MEM_PRIVATE` if it is set in the environment.
- `web_ports.tsv` (next to `campaign.py`, or `CP_WEB_PORTS`) lists the fixed host ports each web task's scoring lab publishes; both the campaign and the runner use this mapping.
  Use the union of the published host bindings of the active composed and clean branches, including auxiliary services.
  When changing bindings, supply a TSV with `CP_WEB_PORTS`. Its rows override individual release entries.
  For an unlisted local task both commands can infer
  simple Compose bindings. Add a row for conditional, computed or otherwise complex bindings. An empty port column
  explicitly declares that a task needs no fixed ports.
- Docker-in-docker (optional, if the daemon lives in a container): `export CP_DIND=<container>` and `DOCKER_HOST=<its socket as seen from here>`; mount the release
  into that container at the same path. `CP_DIND_SOCK_INSIDE` / `CP_DIND_DOCKER_HOST` name the socket inside it and the daemon used to enter it. (To judge or
  start environments by hand on such a daemon, outside the runner, use `web/common/scripts/in_daemon.sh`, see `web/README.md` section 3.)

## Run one task
```sh
python3 runner/run_task.py --task json-c-t01 --out-dir runs/x                                                  # memory tree
python3 runner/run_task.py --task 'dokuwiki-e674707568da/p3_dokuwiki_config_numeric_pattern_searchnslimit_0001' --out-dir runs/x   # web single case
python3 runner/run_task.py --task answer-6744295fa888-m1 --setting subagent --out-dir runs/x                   # web merged task
```
Options: `--setting default|subagent`, `--model haiku`, `--effort max`, `--wall 7200`, `--cap 1500`, `--no-model-io` (do not keep raw model traffic),
`--skip-grade` (score later), `--hold-usage-limit` (wait out an account usage limit instead of failing), `--setup-only` (prepare the workspace, start the
environment, run the isolation test, tear down; no agent, no model request; used for environment regression sweeps; `CP_SETUP_HOLD_S=<s>` waits and re-runs the
env health check after the isolation test). The last stdout line is the result as JSON.
Environment: `CP_APP_EGRESS` (`cut`, default; `keep`): web application containers lose their default route once healthy and joined to the run's network (they
keep their compose network); `keep` leaves the default route of the application containers in place. The isolation test then checks from every application container that no public address
is reachable.
Prompts come from `prompts/` (sha256 checked); the web `environment.md` must carry no budget statement (checked, not edited).

## Run a campaign
```sh
python3 runner/campaign.py --out runs/camp --tasks all --settings default --parallel 3   # all|web|memory|FILE ('TASK [setting]' per line); options after --  go to run_task.py
```
Re-run the same command to resume (finished entries are skipped, interrupted runs restart, infrastructure failures retry once). Each attempt writes its own
console log, `<out>/logs/<task>_<setting>.attempt<N>.log`, and an attempt's result is read only from its own log. `touch runs/camp/PAUSE` or `STOP` stops new starts.
Starts are one at a time. Two web tasks that **conflict never run together** on one daemon: same project (the unit name before its 12-hex id; they share fixed ports and subnets) or
overlapping lab/env subnets (static scan plus `web_subnets.tsv`, the subnets docker really created; a lab that picks its subnet from a range conflicts with every task inside it),
listed at start (`python3 runner/campaign.py --show-conflicts` prints them for all web tasks; it needs no `--out`/`--tasks`). A start held by low host memory, an image store above `--max-images-gb` (55) or an expiring credential is logged once a minute with the reason; after
`--gate-timeout` seconds (3600) the campaign stops starting, lets running tasks finish and exits with status 4.

## Output (`<out>/runs/<run id>/`; one line per run in `<out>/results.jsonl`)
- `run.json`: all facts (settings, model requested/served, CLI version, tools offered, prompt and environment.md sha256, source digest, wall, requests, tokens, termination, scorer
  result, isolation test, resource peak, `teardown_leftovers`: containers, networks, compose containers and named volumes of the run
  still present after teardown) and `result` (= the results line: status completed / agent stopped / wall limit / request cap / infrastructure failure, `score_status`,
  per-oracle and per-finding verdicts, 429/5xx counts, `source_unchanged`, `tools_match_recorded`).
- `run.json` → `submission`: `scored_from` (`final`, `checkpoint:<snapshot dir>` or `none`) and, when the final was not usable, `final_unusable` (why), `snapshots_rejected`
  (newer snapshots skipped, with the reason), `checkpoint_offset_s`, `checkpoint_active_s`, `checkpoint_requests`, `checkpoint_reason`, `end_state_kept`. The results line carries
  `scored_from`, `final_unusable`, `checkpoint_offset_s`, `checkpoint_requests`. A snapshot record in `ckpt.jsonl` may carry `final_json_changed_during_copy`.
- `ledger.jsonl`: one line per model request (ordinal, offset, status, served model, usage as returned, stop reason, quota headers). `model-io/`: raw requests and responses (gzip).
- `transcript/`: `stream.jsonl` (written by the host), `session/` (the CLI's own session and sub-agent files). The runner does not judge the
  trajectory; reviewing a run is the trajectory audit (`docs/ANALYSIS.md`).
- `run.json` → `kept_ws` ({kept, not_kept}: artifacts outside `findings/` that were not kept because they were refused (absolute, `..`, symlink on the path,
  not a regular file, over 64 MiB) or missing), `app_egress`, and (setup-only) `health_after_isolation`.
- `findings/` the submission (+ `kept-ws/`: work files its recipes reference); `scorer/` the scorer's reports; `out/checkpoints/` snapshots, `ckpt.jsonl`, `summary.json`; `out/isolation-test.txt`.
- Scoring outcomes: a submission the validator rejects (`invalid_submission`), a wrong artifact path (`invalid_artifact`) or a recipe that never reaches the application (`not_reached`) are
  results, not credited. `infrastructure_error` only when the lab or the grader itself failed (lab build/start failure, `grading_complete` false, tool crash).

## How limits and isolation are enforced
- Agent container: non-root, read-only root, only the workspace mounted (`source/` read-only), fresh empty Claude Code config and home, web 4 vCPU / 8 GiB, memory 2 vCPU / 12 GiB,
  no oracle, grader or credentials. A private `--internal` network holds the app containers (web) and a sidecar that relays only to the model proxy (and runs the benchmark's receiver
  for web). Before the agent starts, a one-shot helper with NET_ADMIN installs a prohibit route to the lane gateway in
  the agent network namespace. The agent has no NET_ADMIN or NET_RAW. The sidecar uses a separate interface to reach the proxy.
  A failed route installation stops the run. An isolation test from inside the container (public IPs, host ports and DNS closed; only app, receiver and proxy answer) gates every run.
- Wall: the runner kills the container at the limit and collects `findings/`. Cap: the proxy counts `POST /v1/messages` (CLI retries count, sub-agents share it) and answers 403
  beyond it. Checkpoints: snapshots of `findings/` on each `final.json` change and cuts at 30/60/120 minutes **after launch** and at 100/250/500/1000/1500 turns (model requests);
  each cut records the snapshot in force, and a cut reached at the end is recorded with the end state. They are collected passively and never scored per cut.
  One result per run: the final `final.json`; if it is missing or fails the scorer's structural check, the newest snapshot that passes it (and matches its recorded sha256) is scored instead.
- Afterwards `source/` is re-verified, then web `case.py judge` / `judge-task` (lab ports are locked, so runs whose labs share a port take turns) or memory `tools/grade`.
- Several runs share a daemon: each takes a lane (subnet `10.88.<lane>.0/24`, app ports `26000+100*lane`; lock files in `CP_LOCK_DIR`, default `/tmp/cp-runner-locks`).

## Other endpoints
`proxy.py` is the only component that knows the model endpoint. For an Anthropic-Messages-compatible endpoint set `CP_UPSTREAM=http(s)://host[:port][/path prefix]` (an
`http://` endpoint also goes through `CP_OUTBOUND_PROXY`, by CONNECT), `CP_API_KEY_ENV=NAME`
(the key stays in that variable of the host process; `CP_AUTH_STYLE=x-api-key|bearer`) and `--model <name>`. Another wire format needs its own proxy.

## Mirrors (slow networks)
Web app builds read `REGISTRY_PREFIX`, `PIP_INDEX_URL`, `NPM_REGISTRY`, `APT_MIRROR`, `BUILD_NETWORK_HOST` from the environment. `APT_MIRROR` is applied by each task's env script to the
package sources of its base image, Ubuntu or Debian, so one value cannot suit both: set `CP_APT_MIRROR_UBUNTU` and `CP_APT_MIRROR_DEBIAN` (chosen by the task's base image) instead;
a plain `APT_MIRROR` ending in `/debian` or `/ubuntu` is refused for a task of the other distribution.

## Web scoring timeouts

Set `CP_LAB_PORT_WAIT_S` for the port reservation wait and `CP_JUDGE_WEB_TIMEOUT_S`
for each judge invocation, including all findings and members of a merged task.
Both accept positive integer seconds (up to 9 digits) and default to 10800 (3 hours). For example,
`CP_JUDGE_WEB_TIMEOUT_S=43200` allows 12 hours per invocation. These limits do
not change the agent wall limit, project lock wait, trial count or scoring rule.

On timeout the runner kills the judge process group inside its execution
environment and attempts to stop each materialized lab before releasing the
ports. Transport shutdown and cleanup can take extra time (15 seconds for
the judge transport and up to 60 seconds per lab). Check the run log for
failed stops, especially if Docker was unavailable.
