# One-command installer for pi-agent workbench (Windows).
# Tracks the latest commit on main and updates an existing checkout before installing.
#
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Api
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Minimal
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -DryRun
#
# Remote one-liner (no clone needed; cache-busted URL avoids stale jsDelivr/CDN):
#   $u='https://cdn.jsdelivr.net/gh/qiuliang-liangqiu/Palingenesis@main/scripts/install.ps1?cb=' + [guid]::NewGuid().ToString('N'); irm $u | iex
#
# Env vars work too (useful for the piped form, where flags are not available):
#   PI_API=1 PI_YES=1 PI_DRYRUN=1 PI_MINIMAL=1
#   PI_NO_PREREQ=1 PI_NO_TOOLS=1 PI_NO_KNOWLEDGE=1 PI_NO_SUDO=1 PI_REBUILD_KNOWLEDGE=1
#   PI_TOOLS_ALL=1 PI_UPDATE=1 PI_REINSTALL=1 PI_NO_SMOKE=1 PI_NO_VERIFY=1
#   PI_KEY_FILE=... PI_PROVIDER=... PI_MODEL=... PI_BASE_URL=... PI_BRANCH=... PI_WORKDIR=... PI_REPO_URL=...
#
# NOTE: this file is intentionally ASCII-only and has NO BOM. A UTF-8 BOM makes
# `irm | iex` fail to parse ([CmdletBinding] + param at the start).
[CmdletBinding()]
param(
    [switch]$Api,
    [switch]$Tools,
    [switch]$ToolsAll,
    [switch]$Yes,
    [switch]$DryRun,
    [switch]$Minimal,
    [switch]$NoSmoke,
    [switch]$NoVerify,
    [switch]$NoPrereq,
    [switch]$NoTools,
    [switch]$NoKnowledge,
    [switch]$RebuildKnowledge,
    [switch]$NoSudo,
    [switch]$Update,
    [switch]$Reinstall,
    [string]$KeyFile = "",
    [string]$Provider = "deepseek",
    [string]$Model = "deepseek-flash",
    [string]$BaseUrl = "",
    [string]$RepoUrl = "https://github.com/qiuliang-liangqiu/Palingenesis.git",
    [string]$WorkDir = "$HOME\pi-agent",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)
$ErrorActionPreference = "Stop"

function Say($m)  { Write-Host $m -ForegroundColor Cyan }
function Warn($m) { Write-Host $m -ForegroundColor Yellow }
function Die($m)  { Write-Host $m -ForegroundColor Red; exit 1 }

# ---- environment overrides (for `irm | iex`, which cannot pass flags)
if ($env:PI_API -eq "1")              { $Api = $true }
if ($env:PI_TOOLS -eq "1")            { $Tools = $true }
if ($env:PI_TOOLS_ALL -eq "1")        { $ToolsAll = $true }
if ($env:PI_YES -eq "1")              { $Yes = $true }
if ($env:PI_DRYRUN -eq "1")           { $DryRun = $true }
if ($env:PI_MINIMAL -eq "1")          { $Minimal = $true }
if ($env:PI_NO_SMOKE -eq "1")         { $NoSmoke = $true }
if ($env:PI_NO_VERIFY -eq "1")        { $NoVerify = $true }
if ($env:PI_NO_PREREQ -eq "1")        { $NoPrereq = $true }
if ($env:PI_NO_TOOLS -eq "1")         { $NoTools = $true }
if ($env:PI_NO_KNOWLEDGE -eq "1")     { $NoKnowledge = $true }
if ($env:PI_REBUILD_KNOWLEDGE -eq "1"){ $RebuildKnowledge = $true }
if ($env:PI_NO_SUDO -eq "1")          { $NoSudo = $true }
if ($env:PI_UPDATE -eq "1")           { $Update = $true }
if ($env:PI_REINSTALL -eq "1")        { $Reinstall = $true }
if ($env:PI_KEY_FILE)                 { $KeyFile = $env:PI_KEY_FILE }
if ($env:PI_PROVIDER)                 { $Provider = $env:PI_PROVIDER }
if ($env:PI_MODEL)                    { $Model = $env:PI_MODEL }
if ($env:PI_BASE_URL)                 { $BaseUrl = $env:PI_BASE_URL }
if ($env:PI_WORKDIR)                  { $WorkDir = $env:PI_WORKDIR }
if ($env:PI_REPO_URL)                 { $RepoUrl = $env:PI_REPO_URL }
$Branch = if ($env:PI_BRANCH) { $env:PI_BRANCH } else { "main" }

# ---- locate the repo: local script dir, or fetch/update latest into $WorkDir
$root = $null
if ($PSScriptRoot) {
    if (Test-Path (Join-Path $PSScriptRoot "bootstrap.ps1")) {
        $root = Split-Path -Parent $PSScriptRoot
    } elseif (Test-Path (Join-Path (Split-Path -Parent $PSScriptRoot) "scripts\bootstrap.ps1")) {
        $root = Split-Path -Parent $PSScriptRoot
    }
}

if (-not $root) {
    Say "== no local repo, fetching latest ($Branch) into $WorkDir"
    $needZip = $false
    if ((Test-Path (Join-Path $WorkDir ".git")) -and (Get-Command git -ErrorAction SilentlyContinue)) {
        Say "   updating existing checkout (git pull --ff-only)"
        git -C $WorkDir pull --ff-only --quiet
        if ($LASTEXITCODE -eq 0) {
            Say ("   repo now: " + (git -C $WorkDir log --oneline -1))
        } else {
            Warn "git pull failed, trying fetch + reset to origin/$Branch"
            git -C $WorkDir fetch --depth 1 origin $Branch --quiet
            if ($LASTEXITCODE -eq 0) {
                git -C $WorkDir reset --hard FETCH_HEAD --quiet
            }
            if ($LASTEXITCODE -eq 0) {
                Say ("   updated: " + (git -C $WorkDir log --oneline -1))
            } else {
                Warn "sync failed; using existing checkout"
            }
        }
    } elseif (Test-Path (Join-Path $WorkDir "scripts\bootstrap.ps1")) {
        Warn "non-git checkout detected (zip install), refreshing latest zip"
        $needZip = $true
    } else {
        if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null }
        if (Get-Command git -ErrorAction SilentlyContinue) {
            git clone --depth 1 --branch $Branch $RepoUrl $WorkDir
            if ($LASTEXITCODE -eq 0) {
                Say ("   repo now: " + (git -C $WorkDir log --oneline -1))
            } else {
                Warn "git clone failed, trying the zip download"
                Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
            }
        } else {
            $needZip = $true
        }
    }

    $haveBootstrap = Test-Path (Join-Path $WorkDir "scripts\bootstrap.ps1")
    if ($needZip -or (-not $haveBootstrap)) {
        $base = ($RepoUrl -replace '\.git$', '') -replace '^https://github\.com/', 'https://codeload.github.com/'
        $zipUrl = "$base/zip/refs/heads/$Branch"
        Say "== downloading $zipUrl"
        $zip = Join-Path $env:TEMP "Palingenesis.zip"
        Invoke-WebRequest -Uri $zipUrl -OutFile $zip -UseBasicParsing
        $tmp = Join-Path $env:TEMP ("Palingenesis-" + [guid]::NewGuid().ToString("N"))
        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1
        if ($needZip -and (Test-Path $WorkDir)) { Remove-Item -Recurse -Force $WorkDir }
        New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
        Copy-Item -Path (Join-Path $inner.FullName "*") -Destination $WorkDir -Recurse -Force
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
        Say "   repo refreshed from latest $Branch zip"
    }
    $root = $WorkDir
}

Say "== repo: $root"
$bootstrap = Join-Path $root "scripts\bootstrap.ps1"
if (-not (Test-Path $bootstrap)) { Die "scripts\bootstrap.ps1 not found (incomplete download?)" }

# ---- forward to bootstrap.ps1 (which runs as a file, so its BOM is fine)
$args2 = @()
if ($Api)              { $args2 += "-Api" }
if ($Tools)            { $args2 += "-Tools" }
if ($ToolsAll)         { $args2 += "-ToolsAll" }
if ($Yes)              { $args2 += "-Yes" }
if ($DryRun)           { $args2 += "-DryRun" }
if ($Minimal)          { $args2 += "-Minimal" }
if ($NoSmoke)          { $args2 += "-NoSmoke" }
if ($NoVerify)         { $args2 += "-NoVerify" }
if ($NoPrereq)         { $args2 += "-NoPrereq" }
if ($NoTools)          { $args2 += "-NoTools" }
if ($NoKnowledge)      { $args2 += "-NoKnowledge" }
if ($RebuildKnowledge) { $args2 += "-RebuildKnowledge" }
if ($NoSudo)           { $args2 += "-NoSudo" }
if ($Update)           { $args2 += "-Update" }
if ($Reinstall)        { $args2 += "-Reinstall" }
if ($KeyFile)          { $args2 += @("-KeyFile", $KeyFile) }
if ($Provider)         { $args2 += @("-Provider", $Provider) }
if ($Model)            { $args2 += @("-Model", $Model) }
if ($BaseUrl)          { $args2 += @("-BaseUrl", $BaseUrl) }
if ($Rest)             { $args2 += $Rest }

& powershell -NoProfile -ExecutionPolicy Bypass -File $bootstrap @args2
exit $LASTEXITCODE
