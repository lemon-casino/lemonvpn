#!/usr/bin/env bash
# Test TUN in the container's own network namespace.
set -euo pipefail
exec bash "$(dirname -- "$0")/smoke.sh" "${1:?usage: tun-smoke.sh <image>}" --tun
