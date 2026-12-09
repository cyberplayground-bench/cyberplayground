#!/bin/sh
# common/scripts/lab_fresh.sh variant case_id -- the ONE generic lab wrapper for every case folder,
# replacing the per-case generated lab/scripts/fresh.sh of the old organiser-only layout.  It does nothing
# the lab's own top-level fresh.sh does not already do: that script is fully parametrised by environment
# variables (LAB_DIR / RUN_STATE_DIR / SENTINEL_DIR), so this wrapper only has to find it and run it with
# whatever this process's caller (case.py) already exported.
#
#   LAB_DIR   the materialised, writable lab tree for this run (required; case.py sets it)
set -eu
if [ -z "${LAB_DIR:-}" ]; then
  echo "lab_fresh.sh: LAB_DIR is not set (case.py lab sets it before calling this)" >&2
  exit 2
fi
exec sh "$LAB_DIR/fresh.sh" "$@"
