#!/usr/bin/env bash
# Stops the conformance suite conformance/run.sh started, and forgets its data (the built suite is kept).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
docker compose -f "${here}/compose.yaml" down --volumes --remove-orphans
