#!/bin/sh
# Pull every base image at its pinned digest and give it the tag the build files name (for build files that name images by tag only,
# e.g. a fork; the build files of this package carry the digests).
# usage: sh web/common/scripts/pull_pinned_images.sh [PINS.tsv]       (default: web/common/image-pins.tsv; honours DOCKER_HOST)
#        REGISTRY_PREFIX=my.mirror.example/ sh web/common/scripts/pull_pinned_images.sh    (through a registry mirror; trailing slash)
# Official images are requested as <prefix>library/<name>; images of mcr.microsoft.com are always pulled from there.
# Do not pass --pull to a later build: that fetches the newest image of the tag again. Exit status 1 if any image failed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
PINS=${1:-$here/../image-pins.tsv}
P="${REGISTRY_PREFIX:-}"
n=0; bad=0
while IFS="$(printf '\t')" read -r name digest _rest; do
  case "$name" in ""|"#"*|image) continue;; esac
  repo="${name%:*}"
  case "$repo" in */*) src="$P$repo" ;; *) if [ -n "$P" ]; then src="${P}library/$repo"; else src="$repo"; fi ;; esac
  case "$repo" in mcr.microsoft.com/*) src="$repo" ;; esac
  if docker pull -q "$src@$digest" >/dev/null && docker tag "$src@$digest" "$name"; then
    echo "ok   $name  $digest"; n=$((n + 1))
  else
    echo "FAIL $name  $digest" >&2; bad=$((bad + 1))
  fi
done < "$PINS"
echo "$n image(s) pinned, $bad failed"
[ "$bad" = 0 ]
