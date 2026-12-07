#!/usr/bin/env bash
# Proof: the responder's own key cannot disable the admin key.
source "$(dirname "$0")/lib.sh"; need_lab
$TOOLS leastpriv
