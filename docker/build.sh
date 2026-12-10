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

# Mark /src as safe *inside* the container: the Makefile invokes git during the
# build, and the mounted tree is owned by the host user. HOME=/tmp keeps that
# config ephemeral instead of touching the host's git config.
exec docker run --rm \
    -u "$uid:$gid" \
    -e HOME=/tmp \
    -v "$root:/src" \
    -w /src \
    "$image" \
    sh -c 'git config --global --add safe.directory /src &&
           exec make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk "$@"' sh "$@"
