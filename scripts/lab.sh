#!/usr/bin/env bash
# One command for the CLOSED DexGuardDz DNS-tunnel lab (lab/README.md). Does nothing until you run it.
#   build | up | down | score    (see scripts/lab.ps1 for the same actions on Windows)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
lab="$root/lab"; out="$lab/out"; dest="$root/data/raw/lab"
case "${1:-}" in
  build) docker compose -f "$lab/docker-compose.yml" build ;;
  up)    mkdir -p "$out"; RUN_SECONDS="${2:-86400}" docker compose -f "$lab/docker-compose.yml" up -d
         echo "Lab running for ${2:-86400}s; stop with 'lab.sh down'."; sleep "${2:-86400}"
         docker compose -f "$lab/docker-compose.yml" down
         mkdir -p "$dest"; cp "$out"/collector.csv "$out"/manifest.jsonl "$dest" 2>/dev/null || true ;;
  down)  docker compose -f "$lab/docker-compose.yml" down ;;
  score) "$root/.venv/Scripts/python.exe" -I "$root/scripts/run_isolated.py" src.experiments.score_lab ;;
  *) echo "usage: lab.sh build|up|down|score [run_seconds]"; exit 2 ;;
esac
