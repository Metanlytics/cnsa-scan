<#
  PQC Readiness Scanner launcher for Windows (PowerShell 5.1+ or PowerShell 7).
  Checks Python, sets up a private virtual environment, finds OpenSSL 3.5+,
  then starts the interactive wizard (or passes your flags through).

    .\run.ps1                              interactive wizard
    .\run.ps1 --domain acme.com --org Acme flags mode

  If scripts are blocked:  powershell -ExecutionPolicy Bypass -File .\run.ps1
#>
$ErrorActionPreference = "Stop"
$Dir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Venv = Join-Path $Dir ".venv"
$VPy  = Join-Path $Venv "Scripts\python.exe"

function Say($m)  { Write-Host "[cnsa] $m" -ForegroundColor Cyan }
function Warn($m) { Write-Host "[cnsa] $m" -ForegroundColor Yellow }
function Die($m)  { Write-Host "[cnsa] $m" -ForegroundColor Red; exit 1 }

# 1. Python 3.9+
$Py = $null
foreach ($c in @(@("py", "-3"), @("python"), @("python3"))) {
    $exe = Get-Command $c[0] -ErrorAction SilentlyContinue
    if (-not $exe) { continue }
    $pyArgs = @($c | Select-Object -Skip 1)
    & $c[0] @pyArgs -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) { $Py = $c; break }
}
if (-not $Py) { Die "Python 3.9+ not found. Install: winget install Python.Python.3.12" }
$PyExe = $Py[0]; $PyArgs = @($Py | Select-Object -Skip 1)

# 2. Virtual environment with dependencies (first run only)
if (-not (Test-Path $VPy)) {
    Say "First run: creating virtual environment in .venv ..."
    & $PyExe @PyArgs -m venv $Venv
    if ($LASTEXITCODE -ne 0) { Die "Could not create the virtual environment." }
}
& $VPy -c "import cryptography" 2>$null
if ($LASTEXITCODE -ne 0) {
    Say "Installing dependencies ..."
    & $VPy -m pip install --quiet --upgrade pip
    & $VPy -m pip install --quiet cryptography
}
if (($args.Count -eq 0) -or ($args -contains "--aws")) {
    & $VPy -c "import boto3" 2>$null
    if ($LASTEXITCODE -ne 0) { & $VPy -m pip install --quiet boto3; if ($LASTEXITCODE -ne 0) { Warn "boto3 install failed; AWS scan will be skipped." } }
}

# 3. Find OpenSSL 3.5+ (unless the user passed --openssl)
$OsslArgs = @()
if (-not ($args -contains "--openssl")) {
    $cands = @($env:OPENSSL,
               "$env:ProgramFiles\OpenSSL-Win64\bin\openssl.exe",
               "$env:ProgramFiles\OpenSSL\bin\openssl.exe",
               "C:\OpenSSL-Win64\bin\openssl.exe",
               "$env:ProgramFiles\Git\usr\bin\openssl.exe",
               "$env:ProgramFiles\Git\mingw64\bin\openssl.exe")
    $onPath = Get-Command openssl -ErrorAction SilentlyContinue
    if ($onPath) { $cands += $onPath.Source }
    $best = $null; $fallback = $null
    foreach ($c in $cands) {
        if (-not $c -or -not (Test-Path $c)) { continue }
        $v = (& $c version 2>$null) -join " "
        if ($v -match "^OpenSSL (\d+)\.(\d+)") {
            $maj = [int]$Matches[1]; $min = [int]$Matches[2]
            if ($maj -gt 3 -or ($maj -eq 3 -and $min -ge 5)) { $best = $c; break }
            if (-not $fallback) { $fallback = $c }
        }
    }
    if ($best) {
        Say ("Using " + ((& $best version) -join " "))
        $OsslArgs = @("--openssl", $best)
    } else {
        Warn "OpenSSL 3.5+ not found. PQC key exchange will NOT be tested."
        Warn "Fix: winget install ShiningLight.OpenSSL  (or download Win64 OpenSSL 3.5+ from slproweb.com)"
        if ($fallback) { $OsslArgs = @("--openssl", $fallback) }
        elseif (-not $onPath) { Die "No openssl.exe found at all. Install OpenSSL 3.5+ first." }
    }
}

# 4. Run
& $VPy (Join-Path $Dir "cnsa_scan.py") @OsslArgs @args
exit $LASTEXITCODE
