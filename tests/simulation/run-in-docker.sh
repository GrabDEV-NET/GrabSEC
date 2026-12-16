#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) GrabDEV.NET
#
# Runs scenario.sh in a throwaway Debian container (removed afterwards).
# Usage: run-in-docker.sh <path-to-static-grabsec>
set -eu
B=$(realpath "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
exec docker run --rm \
    -v "$B:/opt/grabsec:ro" -v "$HERE:/sim:ro" \
    debian:stable-slim sh -c '
        apt-get update -qq >/dev/null &&
        apt-get install -y -qq --no-install-recommends gcc libc6-dev procps jq >/dev/null &&
        sh /sim/scenario.sh /opt/grabsec /sim'
