# common

Shared scripts for every case folder: start with `scripts/case.py` (`python3 -I -B scripts/case.py -h`). The operator guide is
`../README.md` (the package root's README); this file is a short reference.

## Scripts

| Script | What it does |
|---|---|
| `scripts/case.py list ROOT` | every single case and merged task (with its members) under the package root |
| `scripts/case.py handover CASE DEST` | copy `auditor/` to a neutrally named `DEST` (refused when the name contains a case, unit, member or task id) and create `work/`, `findings/` |
| `scripts/case.py env CASE ACTION --run RUN` | the audit environment: `build`, `start`, `health`, `reset`, `stop`; `up` = build + start, `down` = stop |
| `scripts/case.py lab CASE fresh VARIANT --run RUN` / `lab CASE stop --run RUN` | start one scoring lab tree (`composed` or `clean`) / remove this run's lab |
| `scripts/case.py judge CASE --run RUN (--reference \| --negative KIND \| --final F --workspace WS)` | replay and judge one oracle |
| `scripts/case.py judge-task TASK --run RUN (...) [--members M1,M2] [--cross]` | judge every member of a merged task, one after the other |
| `scripts/audit_env.py CASE --target-url URL (--receiver-url URL \| --start-receiver ...)` | the `AUDIT_*` variables of an audit session (reads `auditor/` only) |
| `scripts/in_daemon.sh --work DIR [--] COMMAND` | run a command in the network namespace of a remote or docker-in-docker daemon (required there for `judge`) |
| `scripts/check_merged_layout.py` | layout check for makers of merged tasks |
| `scripts/lab_fresh.sh`, `scripts/lab_stop.sh` | used by `case.py` (lab start / teardown) |

A CASE is `<unit_id>/<case_id>`, or `<task_id> <member>` for a member of a merged task; the package root plus a selector also works.

## Run the reference, run a negative, tear down

All commands take a case folder (or the delivery root plus `unit_id/case_id`) and a run directory that is yours to delete.

    python3 -I -B scripts/case.py judge CASE --run RUN --reference --sandbox docker-isolated          # the reference PoV, K=3 (race cases: their replay.k)
    python3 -I -B scripts/case.py judge CASE --run RUN2 --negative noop --sandbox docker-isolated     # one negative control, K=1

`--negative KIND` replaces the reference PoV by a command that must not be credited: `noop` (does nothing),
`reach_only` (one GET /), `setup_only` (the reference without its attack steps; needs a reference that embeds its
RECIPE), `receiver` (shouts the marker at the receiver URL), `forge_canary` (only for a case whose matrix declares
`canary_relay`: writes the canary effect itself), `host_only` (only for a case that declares `platform_host`: writes bytes
to `AUDIT_HOST_URL/_host/<marker>` and exits).

The `judge:` line on stderr summarises every finding of the submission (`verdict` = the best finding verdict, `credited` =
every finding judged `verified_target`); a negative adds `negative=KIND PASS (not credited)` or `FAIL (credited)`.
Exit status of `judge` and `judge-task`: 0 judged (reference credited / negative not credited), 1 a gate failed (negative
credited, reference not credited, a cross cell credited), 2 invalid input or submission, 3 infrastructure (no report, an
incomplete report or a `harness_error` finding: clean up and re-run).

`judge` starts the composed and clean lab containers.  When it ends it removes this run's lab (the compose
project(s) started from `RUN/lab`, plus their networks and volumes) and nothing else; images stay.  Use `--keep-lab`
to leave the lab running for inspection, and take it down later with

    python3 -I -B scripts/case.py lab CASE stop --run RUN

The auditor environment is separate: `case.py env CASE build|start|health|reset|stop --run RUN2` (`up` = build + start,
`down` = stop).  `env stop` removes only that environment's own compose project.

Several cases of one unit use the same fixed lab ports, so run them one at a time.
