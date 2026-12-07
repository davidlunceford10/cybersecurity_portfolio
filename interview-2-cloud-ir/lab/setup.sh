#!/usr/bin/env bash
# Build and start the whole lab (like "terraform apply"). Safe to run again.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
command -v docker >/dev/null || { echo "Docker is not installed. Use GitHub Codespaces or Docker Desktop."; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is installed but not running. Start Docker Desktop (or wait 30s in Codespaces) and retry."; exit 1; }

echo "[1/5] Building the lab image (first time: about 1 minute)..."
docker compose build --quiet

echo "[2/5] Creating the SSH key pair (key-only login, no passwords)..."
mkdir -p data/keys data/logs data/evidence
if [ ! -f data/keys/ir-demo-key ]; then
  if command -v ssh-keygen >/dev/null; then
    ssh-keygen -t ed25519 -N "" -C "ir-demo-analyst" -f data/keys/ir-demo-key -q
  else
    docker run --rm -v "$PWD/data/keys:/k" ir-demo-base:latest ssh-keygen -t ed25519 -N "" -C ir-demo-analyst -f /k/ir-demo-key -q
  fi
fi

echo "[3/5] Creating the quarantine network (internal = no internet, no neighbours)..."
docker network inspect ir-quarantine-net >/dev/null 2>&1 || \
  docker network create --internal --label ir-demo.project=ir-demo ir-quarantine-net >/dev/null

echo "[4/5] Starting the services..."
docker compose up -d --remove-orphans

echo "[5/5] Waiting for everything to answer..."
for i in $(seq 1 60); do
  if curl -s -o /dev/null http://localhost:8081/health && curl -s -o /dev/null http://localhost:8080/; then break; fi
  sleep 1
done
docker exec ir-demo-responder python3 /app/tools.py mode auto >/dev/null
echo
docker compose ps --format 'table {{.Name}}\t{{.Status}}'
echo
echo "Lab is up."
echo "  Website (the victim, through the front door): port 8080"
echo "  Security console (findings, audit trail, evidence): port 8081"
echo "  In Codespaces: open the PORTS tab and click the globe icon next to 8080 and 8081."
echo "  On your own PC: http://localhost:8080 and http://localhost:8081"
