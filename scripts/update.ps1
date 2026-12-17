# Update an existing install on Windows: pull the repo, then refresh only the
# config layer. auth.json / settings.json / mcp.json and your local edits are
# never silently lost.
#
#   powershell -ExecutionPolicy Bypass -File scripts\update.ps1
#   ... -DryRun
#   ... -NoPull
#   ... -KeepLocal
#
# Extra arguments are passed through to scripts\update.py.
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoPull,
    [switch]$KeepLocal,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)
$ErrorActionPreference = "Stop"
$Repo = $null
if ($PSScriptRoot -and (Test-Path (Join-Path (Split-Path -Parent $PSScriptRoot) "scripts\update.py"))) {
    $Repo = Split-Path -Parent $PSScriptRoot
} elseif (Test-Path (Join-Path "$HOME\pi-agent" "scripts\update.py")) {
    $Repo = Join-Path $HOME "pi-agent"
}
if (-not $Repo) { Write-Host "no repo found: run scripts\install.ps1 first" -ForegroundColor Red; exit 1 }
$Py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $Py) { $Py = (Get-Command python3 -ErrorAction SilentlyContinue).Source }
if (-not $Py) { Write-Host "python not found" -ForegroundColor Red; exit 1 }

if (-not $NoPull -and (Test-Path (Join-Path $Repo ".git"))) {
    Write-Host "== git pull (fast-forward only)"
    git -C $Repo pull --ff-only --quiet
    if ($LASTEXITCODE -eq 0) {
        Write-Host ("   " + (git -C $Repo log --oneline -1))
    } else {
        $br = (git -C $Repo rev-parse --abbrev-ref HEAD 2>$null)
        if (-not $br) { $br = "main" }
        Write-Host "   ! pull failed, trying fetch + reset to origin/$br" -ForegroundColor Yellow
        git -C $Repo fetch --depth 1 origin $br --quiet
        if ($LASTEXITCODE -eq 0) { git -C $Repo reset --hard FETCH_HEAD --quiet }
        if ($LASTEXITCODE -eq 0) {
            Write-Host ("   " + (git -C $Repo log --oneline -1))
        } else {
            Write-Host "   ! sync failed (local changes or network); using current checkout" -ForegroundColor Yellow
        }
    }
}

# Repair legacy bootstrap profile loader when the persistent execution policy
# blocks unsigned profile.ps1 (otherwise every new PowerShell window errors).
$winProfileHelper = Join-Path $Repo "scripts\win_profile.ps1"
if (Test-Path $winProfileHelper) {
    . $winProfileHelper
    $policy = Get-PiPersistentExecutionPolicy
    if (-not (Test-PiProfileScriptsAllowed -Policy $policy)) {
        $profilePath = Get-PiAllHostsProfilePath
        $res = Remove-PiWorkbenchProfileBlock -ProfilePath $profilePath -DryRun:$DryRun
        if ($res -eq "deleted") { Write-Host "   removed blocked profile loader: $profilePath" }
        elseif ($res -eq "cleaned") { Write-Host "   removed pi workbench block from $profilePath (other content kept)" }
        elseif ($res -eq "would-delete") { Write-Host "   [dry-run] would delete $profilePath (contains only pi workbench block)" }
        elseif ($res -eq "would-clean") { Write-Host "   [dry-run] would remove pi workbench block from $profilePath (other content kept)" }
        if (-not $DryRun) {
            [Environment]::SetEnvironmentVariable("PI_WORKBENCH", (Join-Path $Repo "toolbox"), "User")
        }
        Write-Host "   ExecutionPolicy=$policy blocks profile.ps1; using persistent PI_WORKBENCH env var" -ForegroundColor Yellow
    }
}

$args2 = @("--repo", $Repo)
if ($DryRun) { $args2 += "--dry-run" }
if ($KeepLocal) { $args2 += "--keep-local" }
if ($Rest) { $args2 += $Rest }

& $Py (Join-Path $Repo "scripts\update.py") @args2
exit $LASTEXITCODE
