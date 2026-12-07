#!/usr/bin/env bash
# SIMULATED infection: starts harmless "malware" in the victim that phones home to a C2 domain.
source "$(dirname "$0")/lib.sh"; need_lab
START=$($TOOLS now)
if docker exec ir-demo-victim sh -c 'grep -qs "[m]alware.py" /proc/[0-9]*/cmdline'; then
  echo "The victim is already infected (run ./status.sh to see it)."; exit 0
else
  docker exec -d ir-demo-victim python3 /app/malware.py
  echo "Victim infected: it now contacts update-check.evil-c2.example every 3 seconds."
fi
echo "Watching for the detector (up to 30 seconds)..."
$TOOLS watch "C&C" "$START" 30
