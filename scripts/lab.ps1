<#
One command for the CLOSED DexGuardDz DNS-tunnel lab (lab/README.md). This script PREPARES and controls the
lab; it does nothing until you run it. The lab network is internal-only and publishes no port.

  build    docker compose build         (pull/build images; needs the tools installed per lab/README.md)
  up       run the lab for RUN_SECONDS, then stop and copy the logs to data\raw\lab
  down     stop and remove the containers
  score    build the events table and score the lab with the frozen detector (scored once)

Do NOT start the lab while you still need the PC quiet for the own-traffic capture. The capture runs on
the host; the lab runs in containers; they do not share files, but both use the network. Your call.
#>
param([Parameter(Mandatory=$true)][ValidateSet("build","up","down","score")][string]$Action,
      [int]$RunSeconds = 86400)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$lab = Join-Path $root "lab"
$out = Join-Path $lab "out"
$dest = Join-Path $root "data\raw\lab"
$python = Join-Path $root ".venv\Scripts\python.exe"
$run = Join-Path $root "scripts\run_isolated.py"

switch ($Action) {
  "build" { docker compose -f "$lab\docker-compose.yml" build }
  "up" {
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $env:RUN_SECONDS = "$RunSeconds"
    docker compose -f "$lab\docker-compose.yml" up -d
    Write-Host "Lab running for $RunSeconds s. Ctrl-C here does not stop it; use 'lab.ps1 down'."
    Start-Sleep -Seconds $RunSeconds
    docker compose -f "$lab\docker-compose.yml" down
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Copy-Item "$out\collector.csv","$out\manifest.jsonl" $dest -ErrorAction SilentlyContinue
    Write-Host "Logs copied to $dest (git-ignored)."
  }
  "down" { docker compose -f "$lab\docker-compose.yml" down }
  "score" { & $python -I $run src.experiments.score_lab }
}
