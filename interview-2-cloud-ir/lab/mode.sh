#!/usr/bin/env bash
# ./mode.sh auto      contain automatically within seconds (default)
# ./mode.sh approve   detector finds it, analyst must run ./approve.sh
source "$(dirname "$0")/lib.sh"; need_lab
$TOOLS mode "${1:-auto}"
