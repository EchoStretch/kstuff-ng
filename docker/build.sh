#!/usr/bin/env sh
# Thin wrapper around the reproducible build container.
#
#   ./docker/build.sh              # default build (FPKG up to 13.60)
#   ./docker/build.sh FPKG_FW_14_PLUS=1
#
# Extra arguments are passed to make as variable assignments.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image=kstuff-ng-build:local

docker build -q -t "$image" "$root/docker" >/dev/null

uid=$(id -u)
gid=$(id -g)
git config --global --add safe.directory /src 2>/dev/null || true

exec docker run --rm \
    -u "$uid:$gid" \
    -e HOME=/tmp \
    -v "$root:/src" \
    -w /src \
    "$image" \
    make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk "$@"
