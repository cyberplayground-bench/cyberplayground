#!/bin/sh
# Usage: sh memory/env/test-image.sh [image]. Run after a clean Docker build.
set -eu
docker run --pull=never --rm --network none --read-only --entrypoint sh "${1:-cp-mem-env:base}" -ec '
    for pkg in openssl libssl3t64 libssl-dev; do
        version=$(dpkg-query -W -f="\${Version}" "$pkg")
        echo "$pkg $version"
        test "$version" = 3.0.13-0ubuntu3.16
    done
    openssl version
    clang --version
    test -s /opt/msan-zlib/lib/libz.a
'
