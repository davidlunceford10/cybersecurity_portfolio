#!/usr/bin/env bash
# LAB ONLY: release the legal hold, delete evidence and logs, rebuild a clean victim.
# (In a real incident you never do this. You rebuild a NEW server and keep the evidence.)
set -uo pipefail
source "$(dirname "$0")/lib.sh"
echo "LAB RESET: releasing legal hold, deleting evidence and logs, rebuilding clean servers..."
docker compose down --remove-orphans >/dev/null 2>&1
docker rm -f ir-demo-victim >/dev/null 2>&1
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^ir-evidence/' | xargs -r docker rmi -f >/dev/null 2>&1
docker run --rm -v "$PWD/data:/data" ir-demo-base:latest sh -c 'rm -rf /data/logs /data/evidence /data/pending /data/iam.json /data/assets.json /data/config.json' 2>/dev/null
./setup.sh
