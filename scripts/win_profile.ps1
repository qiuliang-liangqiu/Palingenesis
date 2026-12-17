# Helpers for wiring PI_WORKBENCH on Windows without breaking a Restricted
# execution policy. Dot-source this file from bootstrap.ps1 / update.ps1.
#
# Windows PowerShell refuses to load an unsigned profile.ps1 when the
# persistent policy is Restricted/AllSigned. Older bootstrap versions always
# appended a loader block to the profile, which made every new PowerShell
# window print "cannot be loaded because running scripts is disabled".
# We now persist PI_WORKBENCH as a User environment variable and only touch
# the profile when its policy actually allows local unsigned scripts.

function Get-PiPersistentExecutionPolicy {
    $list = Get-ExecutionPolicy -List
    # Process is intentionally ignored: installers are often launched with
    # `-ExecutionPolicy Bypass`, which must not mask the policy a normal shell
    # will see later.
    foreach ($scope in @("MachinePolicy", "UserPolicy", "CurrentUser", "LocalMachine")) {
        $row = $list | Where-Object { $_.Scope -eq $scope } | Select-Object -First 1
        if ($row -and $row.ExecutionPolicy -and ([string]$row.ExecutionPolicy) -ne "Undefined") {
            return [string]$row.ExecutionPolicy
        }
    }
    return "Restricted"
}

function Test-PiProfileScriptsAllowed {
    param([string]$Policy)
    if (-not $Policy) { $Policy = Get-PiPersistentExecutionPolicy }
    return @("RemoteSigned", "Unrestricted", "Bypass") -contains $Policy
}

function Get-PiAllHostsProfilePath {
    $p = $PROFILE.CurrentUserAllHosts
    if ($p) { return $p }
    $docs = [Environment]::GetFolderPath("MyDocuments")
    if (-not $docs) { $docs = Join-Path $HOME "Documents" }
    return Join-Path $docs "WindowsPowerShell\profile.ps1"
}

function Remove-PiWorkbenchProfileBlock {
    param([string]$ProfilePath, [switch]$DryRun)
    if (-not $ProfilePath -or -not (Test-Path $ProfilePath)) { return "none" }
    $marker = "# >>> pi-agent workbench >>>"
    $lines = @(Get-Content -Path $ProfilePath)
    $has = $false
    foreach ($line in $lines) {
        if ($line -and $line.Contains($marker)) { $has = $true; break }
    }
    if (-not $has) { return "none" }
    $out = New-Object System.Collections.Generic.List[string]
    $inBlock = $false
    foreach ($line in $lines) {
        if ($line -and $line.Contains($marker)) { $inBlock = $true; continue }
        if ($inBlock -and $line -match '^# <<< pi-agent workbench <<<$') {
            $inBlock = $false
            continue
        }
        if (-not $inBlock) { $out.Add([string]$line) }
    }
    $remaining = (($out -join "`n").Trim())
    if ($DryRun) {
        if ($remaining) { return "would-clean" }
        return "would-delete"
    }
    if (-not $remaining) {
        Remove-Item -Path $ProfilePath -Force
        return "deleted"
    }
    Set-Content -Path $ProfilePath -Value $out -Encoding UTF8
    return "cleaned"
}
