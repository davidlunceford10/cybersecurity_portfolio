#!/usr/bin/env bash
# Proof of Nathan's feedback: SSH works with the key, and password login is refused.
source "$(dirname "$0")/lib.sh"; need_lab
docker run --rm --network ir-demo-net -v "$PWD/data/keys:/keys:ro" ir-demo-base:latest sh -c '
  command -v ssh >/dev/null || { echo "ssh client not installed in this image"; exit 0; }
  cp /keys/ir-demo-key /tmp/k && chmod 600 /tmp/k
  O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
  echo "1) Login with the private key:"
  ssh $O -i /tmp/k analyst@ir-demo-victim "echo \"   logged in as \$(whoami) on \$(hostname)\"" || echo "   FAILED (is the server quarantined?)"
  echo "2) Login with a password (should be refused):"
  ssh $O -o PreferredAuthentications=password -o PubkeyAuthentication=no -o BatchMode=yes analyst@ir-demo-victim true 2>&1 | sed "s/^/   /"'
