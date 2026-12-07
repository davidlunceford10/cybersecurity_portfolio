# Shared settings for every script (never run this file directly).
cd "$(dirname "${BASH_SOURCE[0]}")"
TOOLS="docker exec ir-demo-responder python3 /app/tools.py"
need_lab() {
  if ! docker ps --format '{{.Names}}' | grep -q '^ir-demo-responder$'; then
    echo "The lab isn't running. Start it with: ./setup.sh"; exit 1
  fi
}
