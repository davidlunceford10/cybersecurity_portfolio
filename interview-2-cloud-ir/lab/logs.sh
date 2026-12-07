#!/usr/bin/env bash
# The responder's log (like the Lambda's CloudWatch log). Last 25 lines.
source "$(dirname "$0")/lib.sh"; need_lab
docker exec ir-demo-responder sh -c 'tail -n 25 /data/logs/responder.jsonl 2>/dev/null' | \
  docker exec -i ir-demo-responder python3 -c '
import json,sys
for l in sys.stdin:
    r=json.loads(l); print(r["time"][11:23], r["action"].ljust(16), r["msg"])' || echo "(no responder activity yet)"
