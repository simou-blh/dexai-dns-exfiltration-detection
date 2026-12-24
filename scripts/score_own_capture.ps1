<#
.SYNOPSIS
    Score the frozen detectors on the owner's own captured DNS traffic, once, blind.

.DESCRIPTION
    Runs the whole own-capture blind test in the order the protocol fixes, committing each
    stage's raw tables before the next (v7-v10 refuse to run until the previous stage is
    committed). The capture is private browsing history: it is read only inside
    `python -I scripts/run_isolated.py`, never opened here. Every detector reproduces its
    frozen reference first and stops the run if a frozen file changed. The blind test runs
    once: each stage refuses to run a second time.

    This writes only count-and-rate tables under results/tables/ (no name, domain or address
    of real traffic is ever written). It was dry-run end to end on a synthetic fixture
    (tests/fixtures/own_capture_sample/) before being trusted with the real capture.

.EXAMPLE
    .\scripts\score_own_capture.ps1
#>
[CmdletBinding()]
param(
    [switch]$NoPush   # commit between stages (required by the pipeline) but do not push
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw "python venv not found at $py" }

$capture = Join-Path $root 'data\raw\own_capture\queries.csv'
if (-not (Test-Path $capture)) { throw "no capture at data\raw\own_capture\queries.csv - nothing to score" }

function Invoke-Stage {
    param([Parameter(Mandatory)][string]$Module)
    Write-Host ">> $Module" -ForegroundColor Cyan
    $env:LOKY_MAX_CPU_COUNT = '4'; $env:PYTHONUNBUFFERED = '1'
    & $py -I scripts/run_isolated.py $Module
    if ($LASTEXITCODE -ne 0) { throw "stage '$Module' failed (exit $LASTEXITCODE)" }
}

function Save-Stage {
    param([Parameter(Mandatory)][string]$Message, [Parameter(Mandatory)][string[]]$Names)
    foreach ($n in $Names) {
        $rel = "results/tables/blind_own_$n.csv"
        if (-not (Test-Path (Join-Path $root $rel))) { throw "expected output $rel was not written" }
        git add -- $rel
        if ($LASTEXITCODE -ne 0) { throw "git add $rel failed" }
    }
    # Leak guard: nothing private may be staged.
    $staged = git diff --cached --name-only
    $bad = $staged | Where-Object { $_ -match 'data/raw|data/live|\.parquet$|\.joblib$|\.env$|\.venv' }
    if ($bad) { throw "refusing to commit - private paths staged: $($bad -join ', ')" }
    git commit -m $Message -m "Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
    if ($LASTEXITCODE -ne 0) { throw "git commit failed" }
    if (-not $NoPush) {
        git push
        if ($LASTEXITCODE -ne 0) { throw "git push failed" }
    }
}

# 1. v3, v5, v6 (the final system). Writes blind_own_{v3,v5,v6,tunnels,counts}.csv.
Invoke-Stage 'src.experiments.blind_own'
Save-Stage 'own blind test: v3, v5, v6 raw tables' @('v3', 'v5', 'v6', 'tunnels', 'counts')

# 2-5. v7-v10, each scored once for information only; each needs the previous stage committed.
Invoke-Stage 'src.v7.own';  Save-Stage 'own blind test: v7 raw tables'  @('v7',  'v7_tunnels')
Invoke-Stage 'src.v8.own';  Save-Stage 'own blind test: v8 raw tables'  @('v8',  'v8_tunnels')
Invoke-Stage 'src.v9.own';  Save-Stage 'own blind test: v9 raw tables'  @('v9',  'v9_tunnels')
Invoke-Stage 'src.v10.own'; Save-Stage 'own blind test: v10 raw tables' @('v10', 'v10_tunnels')

# 6. Verdict. Reads the committed tables only; writes blind_own_summary{,_tunnels}.csv and prints them.
Write-Host ">> src.experiments.blind_own_summary" -ForegroundColor Cyan
& $py -m src.experiments.blind_own_summary
if ($LASTEXITCODE -ne 0) { throw "summary failed (exit $LASTEXITCODE)" }
Save-Stage 'own blind test: verdict summary' @('summary', 'summary_tunnels')

Write-Host ""
Write-Host "Done. The own-capture blind test is complete. Fill the numbers into" -ForegroundColor Green
Write-Host "docs/results_chapter.md (section 7) and docs/dexguarddz_report.md (section 5.22)." -ForegroundColor Green
