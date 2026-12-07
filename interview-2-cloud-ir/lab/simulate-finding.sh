#!/usr/bin/env bash
# BACKUP: send a labelled [DEMO] finding through the same event bus and responder.
#   ./simulate-finding.sh container   (infected server)
#   ./simulate-finding.sh key         (stolen access key)
source "$(dirname "$0")/lib.sh"; need_lab
case "${1:-}" in container|ec2|server) K=container;; key|iam) K=key;; *) echo "usage: $0 container|key"; exit 1;; esac
$TOOLS simulate "$K"
