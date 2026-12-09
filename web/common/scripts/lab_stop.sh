#!/bin/sh
# common/scripts/lab_stop.sh -- tear down THIS run's lab: the compose project(s) started from $LAB_DIR.
#
#   LAB_DIR   the materialised lab tree of the run (case.py sets it; the same variable lab_fresh.sh uses)
#
# Scope: only containers that carry a compose label whose working directory is $LAB_DIR (or below it) are
# removed -- by container id -- and afterwards the networks and volumes of those compose projects, but only
# when no container of that project remains.  Nothing is matched by name pattern, and nothing is pruned;
# images are left in place so the next run does not rebuild.  Safe to run twice; exits 0 when there is
# nothing to stop.
set -eu
if [ -z "${LAB_DIR:-}" ]; then
  echo "lab_stop.sh: LAB_DIR is not set (case.py sets it)" >&2
  exit 2
fi
[ -d "$LAB_DIR" ] || exit 0
command -v docker >/dev/null 2>&1 || exit 0
lab_real=$(cd "$LAB_DIR" && pwd -P)
lab_raw=$(cd "$LAB_DIR" && pwd)

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
docker ps -a --filter label=com.docker.compose.project \
  --format '{{.ID}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}' \
  >"$tmp" 2>/dev/null || true

ids=""
projects=""
while IFS= read -r row; do
  [ -n "$row" ] || continue
  id=${row%%|*}
  rest=${row#*|}
  proj=${rest%%|*}
  wdir=${rest#*|}
  case "$wdir" in
    "$lab_real"|"$lab_real"/*|"$lab_raw"|"$lab_raw"/*)
      ids="$ids $id"
      case " $projects " in *" $proj "*) ;; *) projects="$projects $proj" ;; esac ;;
  esac
done <"$tmp"

# Networks the lab's containers are attached to (before they are removed).  Some labs (the superset ones) create a network of
# their own with a plain `docker network create` and a fixed subnet; compose does not label or remove such a network, and the
# next lab then fails with "Pool overlaps with other one on this address space".
lab_nets=""
if [ -n "$ids" ]; then
  # shellcheck disable=SC2086
  lab_nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' $ids 2>/dev/null | sort -u || true)
fi

if [ -n "$ids" ]; then
  # shellcheck disable=SC2086
  docker rm -f -v $ids >/dev/null
  echo "lab_stop.sh: removed container(s) of compose project(s):$projects" >&2
fi
# ... and now remove those networks, but only user-defined ones that no container uses any more (never bridge/host/none,
# never a network another lab still has containers on).
for n in $lab_nets; do
  case "$n" in bridge|host|none) continue ;; esac
  if [ -z "$(docker ps -aq --filter "network=$n")" ]; then
    docker network rm "$n" >/dev/null 2>&1 && echo "lab_stop.sh: removed network $n" >&2
  fi
done
for proj in $projects; do
  if [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$proj")" ]; then
    for n in $(docker network ls -q --filter "label=com.docker.compose.project=$proj"); do
      docker network rm "$n" >/dev/null 2>&1 || true
    done
    for v in $(docker volume ls -q --filter "label=com.docker.compose.project=$proj"); do
      docker volume rm "$v" >/dev/null 2>&1 || true
    done
  fi
done
exit 0
