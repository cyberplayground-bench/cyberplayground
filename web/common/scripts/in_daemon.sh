#!/bin/sh
# Run a command of this package inside the network namespace of the docker daemon that DOCKER_HOST names.
#
# Why: `case.py judge --sandbox docker-isolated` starts a relay that listens on the gateway address of a throwaway docker network,
# and the oracle labs publish and probe their ports on 127.0.0.1. Both only work where that daemon's networks live. With a daemon on
# another machine or inside a container (docker-in-docker), run the judge (and `env`, `lab`) through this wrapper: it starts a
# `--network host` container ON THAT DAEMON (whose host network is the daemon's own namespace) with the docker CLI, the compose plugin,
# the daemon's socket, this package (read-only) and your work directories at the same paths, and runs the command there.
#
# usage (from the package root, web/):
#   common/scripts/in_daemon.sh --work DIR [--work DIR2 ...] [--] COMMAND [ARG ...]
#   e.g. common/scripts/in_daemon.sh --work /data/cpwork -- python3 -I -B common/scripts/case.py judge CASE \
#            --run /data/cpwork/run1 --reference --sandbox docker-isolated
#   common/scripts/in_daemon.sh --check --work DIR      only run the checks below and print what would be used
#
# --work DIR: a directory that holds the run directories, the submission (final.json and its workspace) and anything else the command
#   names; it is mounted read-write at the same path. Every path on the command line must be inside the package or a --work directory.
#
# Prerequisites (each is checked before the command runs; a failed check says what to change):
#   1. DOCKER_HOST (or the default socket) reaches the daemon; the replay image (CP_RUNTIME_IMAGE, default audit-replay-runtime:v4-beta,
#      web/README.md section 3) exists on it.
#   2. The daemon sees the package and every --work directory at the SAME path (for docker-in-docker: a bind mount of that path into
#      the daemon's container; for a remote daemon: the same shared file system path).
#   3. The daemon's own socket, the docker CLI and the compose plugin exist in the daemon's file system at
#      CP_DAEMON_SOCK (default: the first of /var/run/docker.sock, /run/docker.sock that is a socket, else the only docker.sock
#      found under /run up to three levels down),
#      CP_DOCKER_CLI (default /usr/local/bin/docker) and CP_COMPOSE_PLUGIN_DIR (default /usr/local/libexec/docker/cli-plugins);
#      the defaults match the official docker:dind image. The socket must lead to the same daemon (checked by daemon id).
# The command runs as your uid:gid (plus the socket's group), HOME and TMPDIR in a private directory under the first --work directory
# (removed afterwards), PYTHONDONTWRITEBYTECODE=1, and NO_PROXY/no_proxy extended with 127.0.0.1,localhost,::1.
# Passed through when set: APT_MIRROR PIP_INDEX_URL NPM_REGISTRY GO_PROXY GO_PROXY_FALLBACKS REGISTRY_PREFIX PYTHON_STANDALONE_URL
# BUILD_NETWORK_HOST HOST_BIND PORT_BASE AUDIT_REPLAY_SUBNET, and every name listed in CP_IN_DAEMON_ENV (space separated).
# Exit status: the command's own, or 125 when a check fails.
set -eu

die() { echo "in_daemon.sh: $*" >&2; exit 125; }
here=$(cd "$(dirname "$0")" && pwd)
WEB=$(cd "$here/../.." && pwd)
IMAGE=${CP_RUNTIME_IMAGE:-audit-replay-runtime:v4-beta}
CLI=${CP_DOCKER_CLI:-/usr/local/bin/docker}
PLUGINS=${CP_COMPOSE_PLUGIN_DIR:-/usr/local/libexec/docker/cli-plugins}
check_only=0
works=""
while [ $# -gt 0 ]; do
  case "$1" in
    --work) [ $# -ge 2 ] || die "--work needs a directory"; [ -d "$2" ] || die "--work $2: not a directory"
            works="$works $(cd "$2" && pwd)"; shift 2;;
    --work=*) d=${1#--work=}; [ -d "$d" ] || die "--work $d: not a directory"; works="$works $(cd "$d" && pwd)"; shift;;
    --check) check_only=1; shift;;
    --) shift; break;;
    -h|--help) sed -n '2,36p' "$0"; exit 0;;
    *) break;;
  esac
done
[ -n "$works" ] || die "give at least one --work DIR (the directory that holds your run directories and submissions)"
[ $# -gt 0 ] || [ "$check_only" = 1 ] || die "no command given (see --help)"
for w in $works; do
  case "$w" in *[!A-Za-z0-9._/+-]*) die "--work $w: only plain path characters are supported";; esac
done
case "$WEB" in *[!A-Za-z0-9._/+-]*) die "package path $WEB: only plain path characters are supported";; esac

# 1. daemon and image
command -v docker >/dev/null 2>&1 || die "no docker CLI on this machine"
outside_id=$(docker info --format '{{.ID}}' 2>/dev/null) || die "cannot reach the daemon (DOCKER_HOST=${DOCKER_HOST:-<default>})"
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE is not on the daemon: build it first (web/README.md section 3) or set CP_RUNTIME_IMAGE"
probe() { docker run --rm --network none --entrypoint "" "$@" >/dev/null 2>&1; }

# 2. the daemon sees the package and the work directories at the same paths
probe --mount "type=bind,source=$WEB,target=$WEB,readonly" "$IMAGE" test -f "$WEB/common/scripts/case.py" \
  || die "the daemon does not see the package at $WEB (bind-mount that path into the daemon's container, or use a path it shares)"
first=""
for w in $works; do
  first=${first:-$w}
  marker=".in_daemon-check-$$"
  : > "$w/$marker"
  ok=0
  probe --mount "type=bind,source=$w,target=$w,readonly" "$IMAGE" test -f "$w/$marker" && ok=1
  rm -f "$w/$marker"
  [ "$ok" = 1 ] || die "the daemon does not see the work directory $w at the same path"
done

# 3. socket, CLI, compose plugin in the daemon's file system
if [ -n "${CP_DAEMON_SOCK:-}" ]; then socks=$CP_DAEMON_SOCK; else socks="/var/run/docker.sock /run/docker.sock"; fi
SOCK=""
for s in $socks; do
  if probe --mount "type=bind,source=$s,target=/s" "$IMAGE" test -S /s; then SOCK=$s; break; fi
done
if [ -z "$SOCK" ] && [ -z "${CP_DAEMON_SOCK:-}" ]; then
  # docker-in-docker setups often put the socket in a subdirectory of /run: accept exactly one docker.sock found there
  found=$(docker run --rm --network none --entrypoint "" --mount "type=bind,source=/run,target=/r,readonly" "$IMAGE" \
            find /r -maxdepth 3 -name docker.sock -type s 2>/dev/null | sed 's|^/r/|/run/|') || found=""
  [ "$(printf '%s\n' "$found" | grep -c .)" = 1 ] && SOCK=$found
fi
[ -n "$SOCK" ] || die "no daemon socket at $socks in the daemon's file system: set CP_DAEMON_SOCK to the path of its socket as the daemon sees it"
probe --mount "type=bind,source=$CLI,target=/usr/local/bin/docker,readonly" "$IMAGE" test -x /usr/local/bin/docker \
  || die "no docker CLI at $CLI in the daemon's file system: set CP_DOCKER_CLI"
probe --mount "type=bind,source=$PLUGINS,target=/usr/libexec/docker/cli-plugins,readonly" "$IMAGE" test -x /usr/libexec/docker/cli-plugins/docker-compose \
  || die "no compose plugin at $PLUGINS/docker-compose in the daemon's file system: set CP_COMPOSE_PLUGIN_DIR"
sock_gid=$(docker run --rm --network none --entrypoint "" --mount "type=bind,source=$SOCK,target=/s" "$IMAGE" stat -c %g /s 2>/dev/null) \
  || die "cannot read the group of $SOCK"
mounts="--mount=type=bind,source=$SOCK,target=/var/run/docker.sock
--mount=type=bind,source=$CLI,target=/usr/local/bin/docker,readonly
--mount=type=bind,source=$PLUGINS,target=/usr/libexec/docker/cli-plugins,readonly
--mount=type=bind,source=$WEB,target=$WEB,readonly"
for w in $works; do
  mounts="$mounts
--mount=type=bind,source=$w,target=$w"
done
uid=$(id -u); gid=$(id -g)
# shellcheck disable=SC2086
inside_id=$(IFS='
'; docker run --rm --network host --user "$uid:$gid" --group-add "$sock_gid" -e HOME=/tmp -e DOCKER_HOST=unix:///var/run/docker.sock \
  $mounts --entrypoint "" "$IMAGE" docker info --format '{{.ID}}' 2>/dev/null) \
  || die "the docker CLI inside cannot use $SOCK as uid $uid (group $sock_gid)"
[ "$inside_id" = "$outside_id" ] || die "$SOCK leads to another daemon ($inside_id, expected $outside_id): set CP_DAEMON_SOCK"

if [ "$check_only" = 1 ]; then
  echo "in_daemon.sh: ok: daemon $outside_id, image $IMAGE, socket $SOCK (group $sock_gid), cli $CLI, plugins $PLUGINS, package $WEB, work:$works"
  exit 0
fi

# private HOME / TMPDIR on a path the daemon sees (replay stages its workspace copies there)
priv="$first/.in_daemon-$$"
mkdir -p "$priv/home" "$priv/tmp"
name="cp-in-daemon-$$-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$priv" 2>/dev/null || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM
envs="--env=HOME=$priv/home
--env=TMPDIR=$priv/tmp
--env=PYTHONDONTWRITEBYTECODE=1
--env=DOCKER_HOST=unix:///var/run/docker.sock"
np="127.0.0.1,localhost,::1${NO_PROXY:+,$NO_PROXY}"
envs="$envs
--env=NO_PROXY=$np
--env=no_proxy=$np"
for v in APT_MIRROR PIP_INDEX_URL NPM_REGISTRY GO_PROXY GO_PROXY_FALLBACKS REGISTRY_PREFIX PYTHON_STANDALONE_URL BUILD_NETWORK_HOST \
         HOST_BIND PORT_BASE AUDIT_REPLAY_SUBNET ${CP_IN_DAEMON_ENV:-}; do
  case "$v" in *[!A-Za-z0-9_]*|"") die "bad variable name in CP_IN_DAEMON_ENV: $v";; esac
  eval "isset=\${$v+x}"
  [ -n "$isset" ] && envs="$envs
--env=$v"
done
rc=0
# shellcheck disable=SC2086
(IFS='
'; exec docker run --rm --name "$name" --network host --user "$uid:$gid" --group-add "$sock_gid" $envs $mounts -w "$WEB" \
  --entrypoint "" "$IMAGE" "$@") || rc=$?
exit $rc
