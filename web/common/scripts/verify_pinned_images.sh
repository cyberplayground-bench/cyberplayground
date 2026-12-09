#!/bin/sh
# Check that each tag of the pins table points, on this daemon, to the image of its pinned digest (run after pull_pinned_images.sh and
# before a build campaign: a `docker pull` of a tag or a build with --pull moves the tag to the newest image).
# usage: sh web/common/scripts/verify_pinned_images.sh [PINS.tsv]     (default: web/common/image-pins.tsv)   exit status 1 if any differs
set -eu
here=$(cd "$(dirname "$0")" && pwd)
PINS=${1:-$here/../image-pins.tsv}
bad=0; n=0
while IFS="$(printf '\t')" read -r name digest _rest; do
  case "$name" in ""|"#"*|image) continue;; esac
  n=$((n + 1))
  digs=$(docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$name" 2>/dev/null || echo missing)
  case "$digs" in
    *"@$digest"*) echo "ok   $name" ;;
    *) echo "DIFF $name (the local image of this tag does not carry $digest)"; bad=$((bad + 1)) ;;
  esac
done < "$PINS"
echo "$n tag(s) checked, $bad differ"
[ "$bad" = 0 ]
