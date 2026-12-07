#!/usr/bin/env bash
# Approval mode: the analyst approves a pending finding.   ./approve.sh latest   or   ./approve.sh 1a2b3c4d
source "$(dirname "$0")/lib.sh"; need_lab
$TOOLS approve "${1:-latest}"
