#Requires -Version 5
<#
Tests for scripts/setup.ps1's release selection: -Version resolves to the named release's own
directory and accepts nothing but the shape of a release version, and the asset is chosen by
the processor architecture. Dot-sources setup.ps1 (which defines functions only then).

  pwsh -File scripts/tests/test-setup-ps1-version.ps1
#>

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
. (Join-Path $RepoRoot 'scripts' 'setup.ps1')
$script:Fail = $false

function Check($desc, $expected, $actual) {
  if ($expected -ne $actual) {
    Write-Host "FAIL: $desc (expected [$expected], got [$actual])" -ForegroundColor Red
    $script:Fail = $true
  } else {
    Write-Host "ok: $desc"
  }
}

$root = 'https://github.com/scimbe/ct-agent/releases/download'
Check 'a candidate resolves to its own release directory' "$root/v0.9.0-ctwrap.rc.1" (Resolve-ReleaseBase '0.9.0-ctwrap.rc.1' $root).Base
Check 'a leading v is accepted' "$root/v0.8.1" (Resolve-ReleaseBase 'v0.8.1' "$root/").Base
Check 'the version is reported without the v' '0.8.1' (Resolve-ReleaseBase ' v0.8.1 ' $root).Version

foreach ($bad in @('', 'latest', '0.9', '0.9.0-', '0.9.0/x', '../v0.8.1', '0.9.0-a..b', '0.9.0+build', '0.9.0 ; calc', 'v', '1.2.3.4')) {
  $refused = $false
  try { Resolve-ReleaseBase $bad $root | Out-Null } catch { $refused = $true }
  Check "-Version '$bad' is refused" $true $refused
}

Check 'AMD64 -> x86_64' 'x86_64' (Get-AssetArch 'AMD64')
Check 'ARM64 -> aarch64' 'aarch64' (Get-AssetArch 'ARM64')
Check 'x86 -> i686' 'i686' (Get-AssetArch 'x86')
Check 'an unknown architecture has no asset' $null (Get-AssetArch 'IA64')

# Without -Version the latest release is what is asked for.
Check 'default is the latest release' 'https://github.com/scimbe/ct-agent/releases/latest/download' $ReleaseBase

if ($script:Fail) { Write-Host 'FAIL: setup.ps1 release selection regressed' -ForegroundColor Red; exit 1 }
Write-Host 'PASS: setup.ps1 selects the release and the asset as documented'
