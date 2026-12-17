# One-shot setup for pi-agent workbench on Windows.
#
#   powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1
#   ... -DryRun          show what would happen
#   ... -NoSmoke         skip smoke tests
#   ... -Yes             non-interactive
#   ... -Minimal         agent layer only: no PI_WORKBENCH, no toolbox smoke, no tools/knowledge
#   ... -NoPrereq/-NoTools/-NoKnowledge   skip auto dependency/tool/knowledge installation
#   ... -RebuildKnowledge  force rebuild cve.db / threat-kb.db
#
# Idempotent. Never touches auth.json / settings.json / mcp.json
# (settings.json is only created from examples/ when missing).
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoSmoke,
    [switch]$Yes,
    [switch]$Minimal,
    [switch]$Api,
    [string]$KeyFile = "",
    [string]$Provider = "deepseek",
    [string]$Model = "deepseek-flash",
    [string]$BaseUrl = "",
    [switch]$NoVerify,
    [switch]$Tools,
    [switch]$ToolsAll,
    [switch]$Prereq,
    [switch]$NoPrereq,
    [switch]$NoTools,
    [switch]$NoKnowledge,
    [switch]$RebuildKnowledge,
    [switch]$NoSudo,
    [switch]$Update,
    [switch]$Reinstall
)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$winProfileHelper = Join-Path $PSScriptRoot "win_profile.ps1"
if (Test-Path $winProfileHelper) { . $winProfileHelper }
$Dest     = if ($env:PI_AGENT_DIR) { $env:PI_AGENT_DIR } else { Join-Path $HOME ".pi\agent" }
$Stamp    = Get-Date -Format "yyyyMMdd-HHmmss"
$Backup   = Join-Path $Dest "backups\$Stamp-install"
$DoPrereq = (-not $NoPrereq) -and (-not $Minimal)
$DoTools  = (-not $NoTools) -and (-not $Minimal)
$DoKnowledge = (-not $NoKnowledge) -and (-not $Minimal)

function Write-Step($n, $msg) { Write-Host "`n[$n/6] $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "  [ok] $msg"   -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!]  $msg"   -ForegroundColor Yellow }
function Fail($msg) { Write-Host "  [x]  $msg"   -ForegroundColor Red; exit 1 }
function Do-It([scriptblock]$sb, [string]$desc) {
    if ($DryRun) { Write-Host "    [dry-run] $desc"; return }
    & $sb
}

Write-Host "pi-agent workbench bootstrap" -ForegroundColor White
Write-Host "    repo:  $RepoRoot"
Write-Host "    agent: $Dest"
if ($DryRun) { Warn "dry-run: nothing will be written" }

# ---------------------------------------------------------------- 1. prerequisites
Write-Step 1 "prerequisites"
$Python = $null
$PyVer = ""
foreach ($c in @("python", "python3", "py")) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if (-not $cmd) { continue }
    try {
        $v = (& $cmd.Source -c "import sys;print('%d.%d'%sys.version_info[:2])" 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $v -match '^\d+\.\d+$') { $Python = $cmd.Source; $PyVer = $v; break }
    } catch { }
}
if (-not $Python) { Fail "python not found (needed by bin\*.py and toolbox)" }
if ([version]$PyVer -lt [version]"3.10") { Fail "python $PyVer too old (need >= 3.10)" }
Ok "python $PyVer ($Python)"

$pre = Join-Path $RepoRoot "scripts\prereq.py"
if (Test-Path $pre) {
    & $Python $pre --quiet 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Warn "前置不完整（python/node/npm/pi/disk/network） - 跑 python scripts\prereq.py 看详情"
        if ($DoPrereq -and -not $DryRun) {
            $pargs = @("--install", "--yes")
            & $Python $pre @pargs
            & $Python $pre --quiet 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "prereq: complete now" } else { Warn "prereq still incomplete" }
        } else {
            Write-Host "      自动安装：powershell -File scripts\bootstrap.ps1 -Prereq"
        }
    } else { Ok "prereq: python/node/npm/pi/disk 齐全" }
}

$Node = Get-Command node -ErrorAction SilentlyContinue
if ($Node) { Ok "node $(& node -v)" } else { Warn "node not found - eval/mirror checks will be skipped" }

$Pi = Get-Command pi -ErrorAction SilentlyContinue
if ($Pi) { Ok "pi found ($($Pi.Source))" }
else {
    Warn "pi not on PATH"
    Write-Host "      install: npm install -g @earendil-works/pi-coding-agent"
    Write-Host "      (config below is still installed; pi-dependent smoke tests are skipped)"
}

# ---------------------------------------------------------------- 2. backup
Write-Step 2 "backup existing agent dir"
$existing = (Test-Path (Join-Path $Dest ".workbench.json")) -or `
            (Test-Path (Join-Path $Dest "AGENTS.md")) -or `
            (Test-Path (Join-Path $Dest "skills"))
$mode = if ($Update) { "update" } elseif ($Reinstall) { "install" } elseif ($existing) { "update" } else { "install" }

if ($existing -and $mode -eq "update") {
    $m = Join-Path $Dest ".workbench.json"
    if (Test-Path $m) {
        try { $base = (Get-Content $m -Raw | ConvertFrom-Json).commit } catch { $base = "?" }
        Ok "baseline commit: $base"
    } else { Warn "no baseline manifest (older install): will back up before overwriting" }
} elseif ($existing) {
    $installed = @()
    foreach ($item in @("AGENTS.md", "VERSION", "keybindings.json", "agents", "bin", "extensions", "prompts", "skills", "worker-extensions", "knowledge", "scripts")) {
        $p = Join-Path $Dest $item
        if (-not (Test-Path $p)) { continue }
        Do-It { New-Item -ItemType Directory -Force -Path $Backup | Out-Null } "mkdir $Backup"
        Do-It { Move-Item -Path $p -Destination (Join-Path $Backup $item) } "backup $item"
        Ok "backed up $item"
        $installed += $item
    }
} else { Ok "nothing to back up" }

# ---------------------------------------------------------------- 3. install / update
if ($mode -eq "update" -and $existing) {
    Write-Step 3 "update agent/ -> $Dest (incremental)"
    $uargs = @("--agent-dir", $Dest, "--repo", $RepoRoot)
    if ($DryRun) { $uargs += "--dry-run" }
    if ($Yes) { $uargs += "--yes" }
    & $Python (Join-Path $RepoRoot "scripts\update.py") @uargs
    if ($LASTEXITCODE -ne 0) { Fail "incremental update failed; use -Reinstall for a full reinstall" }
} else {
    Write-Step 3 "install agent/ -> $Dest"
    if ($existing) { Ok "full reinstall (previous copy kept in $Backup)" }
    Do-It { New-Item -ItemType Directory -Force -Path $Dest | Out-Null } "mkdir $Dest"
    foreach ($item in @("AGENTS.md", "VERSION", "keybindings.json", "agents", "bin", "extensions", "prompts", "knowledge", "skills", "worker-extensions", "scripts")) {
        $src = Join-Path (Join-Path $RepoRoot "agent") $item
        if (-not (Test-Path $src)) { continue }
        Do-It { Copy-Item -Path $src -Destination (Join-Path $Dest $item) -Recurse -Force } "copy $item"
        Ok $item
    }
}

$upd = Join-Path (Join-Path $RepoRoot "scripts") "update.py"
if (-not $DryRun -and (Test-Path $upd)) {
    & $Python $upd --agent-dir $Dest --record-only *> $null
    if ($LASTEXITCODE -eq 0) { Ok "baseline manifest written" } else { Warn "could not write baseline manifest" }
}

Write-Step 4 "settings"
$settings = Join-Path $Dest "settings.json"
$example  = Join-Path $RepoRoot "examples\settings.example.json"
if (Test-Path $settings) {
    Ok "settings.json exists (left untouched)"
} elseif (Test-Path $example) {
    Do-It { Copy-Item $example $settings } "create settings.json"
    Ok "created settings.json from example - edit provider/model"
}
if (Test-Path (Join-Path $Dest "auth.json")) { Ok "auth.json exists (left untouched)" }
else { Warn "no auth.json - put your model key there (see examples\README.md)" }
if (Test-Path (Join-Path $Dest "mcp.json")) { Ok "mcp.json exists (left untouched)" }

# ---------------------------------------------------------------- 5. PI_WORKBENCH
Write-Step 5 "PI_WORKBENCH"
if ($Minimal) {
    Warn "-Minimal: skipped (the agent layer does not need toolbox)"
} else {
    $envFile = Join-Path $Dest "workbench.env"
    $toolbox = Join-Path $RepoRoot "toolbox"
    Do-It { "`$env:PI_WORKBENCH = `"$toolbox`"" | Set-Content -Path $envFile -Encoding UTF8 } "write workbench.env"
    Ok "wrote $envFile"

    # Make PI_WORKBENCH available to new shells without requiring a profile
    # script (works even when ExecutionPolicy blocks unsigned profiles).
    Do-It { [Environment]::SetEnvironmentVariable("PI_WORKBENCH", $toolbox, "User") } "set user env PI_WORKBENCH"

    $profilePath = if (Get-Command Get-PiAllHostsProfilePath -ErrorAction SilentlyContinue) {
        Get-PiAllHostsProfilePath
    } else { $PROFILE.CurrentUserAllHosts }
    if (-not $profilePath) {
        $docs = [Environment]::GetFolderPath("MyDocuments")
        if (-not $docs) {
            $docs = Join-Path $HOME "Documents"
            if (-not $DryRun) { New-Item -ItemType Directory -Force -Path $docs | Out-Null }
        }
        $profilePath = Join-Path $docs "WindowsPowerShell\profile.ps1"
    }
    $policy = if (Get-Command Get-PiPersistentExecutionPolicy -ErrorAction SilentlyContinue) {
        Get-PiPersistentExecutionPolicy
    } else { "Restricted" }
    $profileAllowed = if (Get-Command Test-PiProfileScriptsAllowed -ErrorAction SilentlyContinue) {
        Test-PiProfileScriptsAllowed -Policy $policy
    } else { $false }
    if (-not $profileAllowed) {
        # Old bootstrap versions appended a loader here and made every new
        # PowerShell window fail under the default Restricted policy. Remove
        # only our marker block; delete the file if nothing else remains.
        $profileOther = $false
        if (Get-Command Remove-PiWorkbenchProfileBlock -ErrorAction SilentlyContinue) {
            $res = Remove-PiWorkbenchProfileBlock -ProfilePath $profilePath -DryRun:$DryRun
            if ($res -eq "deleted") { Ok "removed blocked profile loader: $profilePath" }
            elseif ($res -eq "cleaned") {
                Ok "removed pi workbench block from $profilePath (other content kept)"
                $profileOther = $true
            } elseif ($res -eq "would-delete") {
                Write-Host "    [dry-run] would delete $profilePath (contains only pi workbench block)"
            } elseif ($res -eq "would-clean") {
                Write-Host "    [dry-run] would remove pi workbench block from $profilePath (other content kept)"
                $profileOther = $true
            }
        }
        Warn "ExecutionPolicy=$policy blocks unsigned profile.ps1; using persistent user env PI_WORKBENCH instead"
        if ($profileOther) {
            Warn "$profilePath still has other content; remove it or allow local scripts (Set-ExecutionPolicy -Scope CurrentUser RemoteSigned) if PowerShell reports an error"
        }
    } else {
        $marker = "# >>> pi-agent workbench >>>"
        # PS 5.1 only dot-sources .ps1 files: `. "workbench.env"` silently does nothing.
        # Load the snippet through Invoke-Expression so any file extension works.
        $loader = "if (Test-Path `"$envFile`") { Get-Content `"$envFile`" -Raw | Invoke-Expression }"
        $legacy = ". `"$envFile`""
        $hasMarker = (Test-Path $profilePath) -and (Select-String -Path $profilePath -SimpleMatch $marker -Quiet)
        if ($hasMarker) {
            $profileText = Get-Content -Path $profilePath -Raw
            if ($profileText.Contains($legacy)) {
                Do-It { $profileText.Replace($legacy, $loader) | Set-Content -Path $profilePath -Encoding UTF8 } "repair profile loader"
                if ($DryRun) { Write-Host "    [dry-run] would repair loader in $profilePath" } else { Ok "repaired loader in $profilePath" }
            } elseif ($profileText.Contains($loader)) {
                Ok "$profilePath already loads workbench.env"
            } else {
                Ok "$profilePath already has the workbench block"
            }
        } else {
            $go = $Yes -or $DryRun
            if (-not $go) {
                $answer = Read-Host "    append to $profilePath ? [Y/n]"
                $go = -not ($answer -match '^[nN]')
            }
            if ($go) {
                Do-It {
                    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $profilePath) | Out-Null
                    Add-Content -Path $profilePath -Value @("", $marker, $loader, "# <<< pi-agent workbench <<<")
                } "update profile"
                if ($DryRun) { Write-Host "    [dry-run] would update $profilePath" } else { Ok "updated $profilePath" }
            } else {
                Warn "skipped; add manually:  $loader"
            }
        }
    }
    $env:PI_WORKBENCH = $toolbox
}

# ---------------------------------------------------------------- 6. smoke
Write-Step 6 "smoke tests"
$script:Failed = $false
function Smoke([string]$name, [scriptblock]$sb) {
    if ($DryRun) { Write-Host "    [dry-run] $name"; return }
    try { & $sb *> $null; if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { throw "exit $LASTEXITCODE" }; Ok $name }
    catch { Warn "FAILED: $name"; $script:Failed = $true }
}
if ($NoSmoke) {
    Warn "-NoSmoke: skipped"
} else {
    Smoke "scan_injection --help" { & $Python (Join-Path $Dest "bin\scan_injection.py") --help }
    Smoke "triage_gate status"    { & $Python (Join-Path $Dest "bin\triage_gate.py") status }
    if (-not $Minimal) { Smoke "framework cli --help"  { $env:PYTHONPATH = (Join-Path $RepoRoot "toolbox"); & $Python -m framework.cli --help } }
    $tk = Join-Path $RepoRoot "scripts\toolkit.py"
    if (Test-Path $tk) { Smoke "toolkit --check" { & $Python $tk --check } }
    Smoke "no-secrets check"      { & $Python (Join-Path $RepoRoot "scripts\check_no_secrets.py") --quiet }
    if ($Node -and (Test-Path (Join-Path $RepoRoot "eval\mirror\score.mjs"))) {
        Smoke "eval/mirror verify" { & $Node (Join-Path $RepoRoot "eval\mirror\score.mjs") verify }
    }
}

# ---------------------------------------------------------------- 7. api (optional)
if ($Api) {
    Write-Host "`n[7/7] API (-Api)" -ForegroundColor Cyan
    $DEFAULT = Join-Path $HOME ".pi\agent"
    # compare full paths, not Resolve-Path: a missing dir would make null -eq null "true"
    try { $isDefault = ([IO.Path]::GetFullPath($Dest) -eq [IO.Path]::GetFullPath($DEFAULT)) }
    catch { $isDefault = ($Dest -eq $DEFAULT) }   # non-Windows path from Git-Bash/MSYS
    $ready = $false
    if ($isDefault -and (Get-Command pi -ErrorAction SilentlyContinue)) {
        try {
            $out = & pi auth check --provider $Provider --json 2>$null
            $ready = ($out -join "") -match '"status":"ready"'
        } catch { }
    }
    if ($ready) {
        Ok "$Provider already ready"
    } elseif ($DryRun) {
        Warn "[dry-run] would configure $Provider (key from -KeyFile or hidden prompt)"
        Warn "[dry-run] would write auth.json / settings.json"
    } else {
        $key = ""
        if ($KeyFile) {
            if (-not (Test-Path $KeyFile)) { Warn "key file not found: $KeyFile" }
            else { $key = (Get-Content $KeyFile -Raw).Trim() }
        } else {
            $sec = Read-Host "paste $Provider api key (hidden)" -AsSecureString
            if ($sec) {
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
                try { $key = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
                finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            }
        }
        if (-not $key) {
            Warn "no key provided - run: pi auth login $Provider --api-key"
        } else {
            New-Item -ItemType Directory -Force -Path $Dest | Out-Null
            $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
            foreach ($f in @("auth.json", "settings.json", "models.json")) {
                $fp = Join-Path $Dest $f
                if (Test-Path $fp) { Copy-Item $fp "$fp.bak-$stamp"; Ok "backup $f" }
            }
            $authPath = Join-Path $Dest "auth.json"
            $auth = if (Test-Path $authPath) { Get-Content $authPath -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
            $auth | Add-Member -NotePropertyName $Provider -NotePropertyValue ([pscustomobject]@{ type = "api_key"; key = $key }) -Force
            $auth | ConvertTo-Json -Depth 8 | Set-Content $authPath -Encoding UTF8
            Ok "wrote auth.json"

            $stPath = Join-Path $Dest "settings.json"
            $st = if (Test-Path $stPath) { Get-Content $stPath -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
            $st | Add-Member -NotePropertyName defaultProvider -NotePropertyValue $Provider -Force
            $st | Add-Member -NotePropertyName defaultModel -NotePropertyValue $Model -Force
            $st | Add-Member -NotePropertyName defaultThinkingLevel -NotePropertyValue "max" -Force
            $st | ConvertTo-Json -Depth 8 | Set-Content $stPath -Encoding UTF8
            Ok "wrote settings.json"

            if ($BaseUrl) {
                $mp = Join-Path $Dest "models.json"
                $mc = if (Test-Path $mp) { Get-Content $mp -Raw | ConvertFrom-Json } else { [pscustomobject]@{ } }
                if (-not $mc.PSObject.Properties["providers"]) { $mc | Add-Member -NotePropertyName providers -NotePropertyValue ([pscustomobject]@{}) }
                $entry = [pscustomobject]@{ baseUrl = $BaseUrl; api = "openai-completions" }
                $mc.providers | Add-Member -NotePropertyName $Provider -NotePropertyValue $entry -Force
                $mc | ConvertTo-Json -Depth 8 | Set-Content $mp -Encoding UTF8
                Ok "wrote models.json"
            }
        }
    }
    if (-not $NoVerify -and -not $DryRun -and $isDefault -and (Get-Command pi -ErrorAction SilentlyContinue)) {
        try {
            $reply = & pi -p "reply with the single word: pong" 2>$null
            if (($reply -join "") -match "pong") { Ok "end-to-end: model replied" }
            else { Warn "model did not reply - check: pi auth check --provider $Provider --json"; $script:Failed = $true }
        } catch { Warn "verify failed: $_"; $script:Failed = $true }
    }
}

# ---------------------------------------------------------------- 8. tools (auto)
if ($DoTools) {
    Write-Host "`n[8/9] tools (auto)" -ForegroundColor Cyan
    $st = Join-Path $RepoRoot "scripts\setup-tools.py"
    if (-not (Test-Path $st)) {
        Warn "scripts\setup-tools.py not found - skipping"
    } else {
        $targs = @("--auto")
        if ($DryRun) { $targs += "--dry-run" } else { $targs += "--yes" }
        if (-not $NoSudo) { $targs += "--allow-sudo" }
        if ($ToolsAll) { $targs += "--all-groups" }
        & $Python $st @targs
        if ($LASTEXITCODE -ne 0) { Warn "setup-tools reported problems" }
    }
} elseif ($Minimal -or $NoTools) {
    Warn "tools skipped (-NoTools/-Minimal)"
}

# ---------------------------------------------------------------- 9. knowledge (auto)
if ($DoKnowledge) {
    Write-Host "`n[9/9] knowledge (CVE / Threat-KB)" -ForegroundColor Cyan
    $sk = Join-Path $RepoRoot "scripts\setup_knowledge.py"
    if (-not (Test-Path $sk)) {
        Warn "scripts\setup_knowledge.py not found - skipping"
    } elseif ($DryRun) {
        $kargs = @("--agent-dir", $Dest)
        if ($RebuildKnowledge) { $kargs += "--force" }
        Write-Host "    [dry-run] $Python $sk $($kargs -join ' ')"
    } else {
        $kargs = @("--agent-dir", $Dest)
        if ($RebuildKnowledge) { $kargs += "--force" }
        & $Python $sk @kargs
        if ($LASTEXITCODE -ne 0) { Warn "knowledge build failed - run: python scripts\setup_knowledge.py --agent-dir `"$Dest`"" }
    }
} elseif ($Minimal -or $NoKnowledge) {
    Warn "knowledge skipped (-NoKnowledge/-Minimal)"
}

# ---------------------------------------------------------------- summary
Write-Host ""
if ($script:Failed) { Write-Host "bootstrap finished with warnings - see FAILED lines above" -ForegroundColor Yellow }
else { Write-Host "bootstrap OK" -ForegroundColor Green }
Write-Host @"

  agent dir : $Dest
  backup    : $Backup  (if anything was replaced)
  workbench : `$env:PI_WORKBENCH = "$RepoRoot\toolbox" (also persisted at User scope)

  next:
    1) edit $Dest\settings.json (provider/model)
    2) put the model key in $Dest\auth.json  (see examples\README.md)
    3) restart pi, then:  /reload
    4) doctor:  python $RepoRoot\scripts\doctor.py
"@
if ($script:Failed) { exit 1 }
