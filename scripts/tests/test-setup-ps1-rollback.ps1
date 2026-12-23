#Requires -Version 5
<#
R2-2 for scripts/setup.ps1: a bare install (no -Version) does not go back to an older release
than the ct-agent.exe already installed; naming a version or CT_AGENT_ALLOW_DOWNGRADE=1 is the
operator's decision. Compare-ReleaseVersion is held against the order `ct-agent update` uses, and
Get-OlderThanInstalledMessage against a stand-in ct-agent.exe.

  pwsh -File scripts/tests/test-setup-ps1-rollback.ps1
#>
$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$Setup = Join-Path $RepoRoot 'scripts' 'setup.ps1'
$script:Fail = $false
function Check($desc, $expected, $actual) {
  if ($expected -ne $actual) { Write-Host "FAIL: $desc (expected [$expected], got [$actual])" -ForegroundColor Red; $script:Fail = $true }
  else { Write-Host "ok: $desc" }
}
. $Setup

foreach ($c in @(
  @('0.8.2', '0.9.0', -1), @('0.9.0', '0.8.2', 1), @('0.7.9', '0.7.12', -1), @('v0.7.12', '0.7.12', 0),
  @('0.9.0-ctwrap.rc.1', '0.9.0', -1), @('0.9.0', '0.9.0-ctwrap.rc.3', 1),
  @('0.9.0-ctwrap.rc.2', '0.9.0-ctwrap.rc.10', -1), @('0.9.0-ctwrap.rc.3', '0.8.2', 1),
  @('0.8.2', '0.9.0-ctwrap.rc.3', -1), @('1.0.0-rc.1', '1.0.0-rc.1.1', -1))) {
  Check "Compare-ReleaseVersion $($c[0]) $($c[1])" $c[2] (Compare-ReleaseVersion $c[0] $c[1])
}

# A stand-in ct-agent.exe: an executable script that says what version it is (pwsh on Linux and
# macOS runs it; on Windows a real exe would be needed, so this part is skipped there).
if ($IsWindows) { Write-Host 'SKIP: stand-in ct-agent.exe needs a Unix pwsh'; if ($script:Fail) { exit 1 } else { exit 0 } }
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-agent-rollback-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Push-Location $work
try {
  function Set-Installed([string]$version) {
    Set-Content -Path (Join-Path $work 'ct-agent.exe') -Value "#!/bin/sh`necho `"ct-agent $version`"`n" -NoNewline
    & chmod +x (Join-Path $work 'ct-agent.exe')
  }
  function Manifest([string]$version) { return @('ct-agent-release v1', "version $version", 'artifact 00 1 ct-agent-windows-x86_64.exe', '') }
  $script:Version = $null; $env:CT_AGENT_ALLOW_DOWNGRADE = $null

  Check 'nothing installed: no refusal' $null (Get-OlderThanInstalledMessage (Manifest '0.8.1'))
  Set-Installed '0.9.0-ctwrap.rc.3'
  $m = Get-OlderThanInstalledMessage (Manifest '0.8.2')
  Check 'installed rc.3, latest 0.8.2: refused' $true ($m -match 'not going back to an older release')
  Check 'the refusal names the way out' $true (($m -match '-Version 0.8.2') -and ($m -match 'CT_AGENT_ALLOW_DOWNGRADE'))
  Check 'an upgrade is not refused' $null (Get-OlderThanInstalledMessage (Manifest '0.9.0'))
  Check 'the same version is not refused' $null (Get-OlderThanInstalledMessage (Manifest '0.9.0-ctwrap.rc.3'))
  $env:CT_AGENT_ALLOW_DOWNGRADE = '1'
  Check 'CT_AGENT_ALLOW_DOWNGRADE=1 allows it' $null (Get-OlderThanInstalledMessage (Manifest '0.8.2'))
  $env:CT_AGENT_ALLOW_DOWNGRADE = $null
  $script:Version = '0.8.2'
  Check '-Version names it: allowed' $null (Get-OlderThanInstalledMessage (Manifest '0.8.2'))
} finally {
  Pop-Location
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
if ($script:Fail) { exit 1 }
Write-Host 'test-setup-ps1-rollback: all checks passed'
