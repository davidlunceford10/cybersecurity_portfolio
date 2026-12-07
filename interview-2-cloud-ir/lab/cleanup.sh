#!/usr/bin/env bash
# Delete EVERYTHING (like terraform destroy). Refuses while evidence is on legal hold,
# just like AWS termination protection blocks terraform destroy.
#   ./cleanup.sh                  -> refuses if there is a legal hold
#   ./cleanup.sh --release-hold   -> releases the hold and deletes everything
set -uo pipefail
source "$(dirname "$0")/lib.sh"
if ls data/evidence/*/LEGAL_HOLD >/dev/null 2>&1 && [ "${1:-}" != "--release-hold" ]; then
  echo "REFUSED: evidence is on legal hold:"; ls -d data/evidence/*/ 2>/dev/null | sed 's/^/  /'
  echo "Copy anything you need, then run: ./cleanup.sh --release-hold"; exit 1
fi
echo "Releasing legal hold and deleting the lab..."
docker compose down --remove-orphans --volumes >/dev/null 2>&1
docker rm -f ir-demo-victim >/dev/null 2>&1
docker run --rm -v "$PWD/data:/data" ir-demo-base:latest sh -c 'rm -rf /data/*' 2>/dev/null
rm -rf data 2>/dev/null
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^ir-evidence/' | xargs -r docker rmi -f >/dev/null 2>&1
docker network rm ir-quarantine-net >/dev/null 2>&1
docker rmi -f ir-demo-base:latest >/dev/null 2>&1
echo "Destroy complete! Containers, networks, images, evidence and logs are all gone."
