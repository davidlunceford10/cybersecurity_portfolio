#!/usr/bin/env bash
# SIMULATED attacker uses the stolen key, then we watch the detector and responder react.
source "$(dirname "$0")/lib.sh"; need_lab
START=$($TOOLS now)
docker exec ir-demo-attacker python3 /app/attacker.py
echo
echo "Watching for the detector (up to 10 seconds)..."
$TOOLS watch AccessDenied "$START" 10
