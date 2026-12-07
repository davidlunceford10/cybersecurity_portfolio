#!/usr/bin/env bash
# The full incident timeline: audit trail + findings + responses in time order.
source "$(dirname "$0")/lib.sh"; need_lab
$TOOLS timeline
