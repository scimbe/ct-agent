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

foreach ($bad in @('', 'latest', '0.9', '0.9.0-', '0.9.0/x', '../v0.8.1', '0.9.0-a..b', '0.9.0+build', '0.9.0 ; calc', 'v', '1.2.3.4', "0.9.0`nx", "x`n0.9.0", "0.9.0`n`nx", "0.9.0`r`nx")) {
  $refused = $false
  try { Resolve-ReleaseBase $bad $root | Out-Null } catch { $refused = $true }
  Check "-Version '$($bad -replace "`r", '\r' -replace "`n", '\n')' is refused" $true $refused
}

Check 'AMD64 -> x86_64' 'x86_64' (Get-AssetArch 'AMD64')
Check 'ARM64 -> aarch64' 'aarch64' (Get-AssetArch 'ARM64')
Check 'x86 -> i686' 'i686' (Get-AssetArch 'x86')
Check 'an unknown architecture has no asset' $null (Get-AssetArch 'IA64')

# Without -Version the latest release is what is asked for.
Check 'default is the latest release' 'https://github.com/scimbe/ct-agent/releases/latest/download' $ReleaseBase

# Before anything is downloaded: when the check of the hybrid manifest is certain to be needed.
$savedEnv = @{ V = $env:CT_AGENT_VERIFIER; C = $env:CT_AGENT_ALLOW_CLASSIC_RELEASE; P = $env:CT_AGENT_PYTHON }
$env:CT_AGENT_VERIFIER = $null; $env:CT_AGENT_ALLOW_CLASSIC_RELEASE = $null; $env:CT_AGENT_PYTHON = $null
Check 'a named candidate needs the checker' $true (Test-ReleaseCheckerNeeded $true '0.9.0-ctwrap.rc.3' 'direct')
Check 'v0.8.1 is pinned by SHA-256 and needs none' $false (Test-ReleaseCheckerNeeded $true '0.8.1' 'direct')
Check 'v0.8.2 is pinned by SHA-256 and needs none' $false (Test-ReleaseCheckerNeeded $true '0.8.2' 'direct')
Check 'v0.8.3 is pinned by SHA-256 and needs none' $false (Test-ReleaseCheckerNeeded $true '0.8.3' 'direct')
foreach ($other in @('0.8.0', '0.8.4', '0.8.10', '0.8.22', '0.9.0', '0.8.2-rc.1', 'v0.8.2', '0.8.2 ', '')) {
  Check "'$other' is not one of the pinned releases" $false (Test-PreHybridVersion $other)
}
Check 'the pinned versions are 0.8.1, 0.8.2 and 0.8.3' $true ((Test-PreHybridVersion '0.8.1') -and (Test-PreHybridVersion '0.8.2') -and (Test-PreHybridVersion '0.8.3'))
Check 'without -Version the question is asked at the download' $false (Test-ReleaseCheckerNeeded $false '' 'direct')
Check 'the Docker mode downloads no binary' $false (Test-ReleaseCheckerNeeded $true '0.9.0-ctwrap.rc.3' 'docker')
$env:CT_AGENT_VERIFIER = 'C:\ct-agent.exe'
Check 'an installed ct-agent is the checker' $false (Test-ReleaseCheckerNeeded $true '0.9.0-ctwrap.rc.3' 'direct')
$env:CT_AGENT_VERIFIER = $null; $env:CT_AGENT_ALLOW_CLASSIC_RELEASE = '1'
Check 'a private mirror on its classic checks needs none' $false (Test-ReleaseCheckerNeeded $true '0.7.0' 'direct')
$env:CT_AGENT_ALLOW_CLASSIC_RELEASE = $null

# The pinned digests: every one is 64 hex digits (a TODO-FILL placeholder left in a block
# fails here), each Windows asset has one for each of v0.8.1, v0.8.2 and v0.8.3, and the table decides.
$winAssets = @('ct-agent-windows-aarch64.exe', 'ct-agent-windows-i686.exe', 'ct-agent-windows-x86_64.exe')
foreach ($a in $winAssets) {
  $all = @($PreHybridSha256[$a])
  Check "$a pins three digests (v0.8.1, v0.8.2, v0.8.3)" 3 $all.Count
  foreach ($d in $all) { Check "$a pins a 64-hex digest ($d)" $true ($d -cmatch '^[0-9a-f]{64}$') }
  Check "$a (v0.8.1 digest) is accepted" $true (Test-PreHybridDigest $a $all[0])
  Check "$a (v0.8.2 digest) is accepted" $true (Test-PreHybridDigest $a $all[1])
  Check "$a (v0.8.3 digest) is accepted" $true (Test-PreHybridDigest $a $all[2])
  Check "$a (upper-case spelling of a pinned digest) is accepted" $true (Test-PreHybridDigest $a $all[0].ToUpperInvariant())
  Check "$a (unknown digest) is refused" $false (Test-PreHybridDigest $a ('0' * 64))
  Check "$a (empty digest) is refused" $false (Test-PreHybridDigest $a '')
  $other = $winAssets | Where-Object { $_ -ne $a } | Select-Object -First 1
  Check "$a (digest of another asset) is refused" $false (Test-PreHybridDigest $a @($PreHybridSha256[$other])[0])
}
Check 'an asset that is not pinned is refused' $false (Test-PreHybridDigest 'ct-agent-linux-x86_64' @($PreHybridSha256[$winAssets[0]])[0])
Check 'a TODO placeholder never matches a download' $false (Test-PreHybridDigest $winAssets[0] 'TODO-FILL-V0.8.2-SHA256')
$message = Get-PythonMissingMessage 'nothing was downloaded, nothing was installed'
Check 'the message says what is missing' $true ($message.StartsWith('Python 3 is missing (looked for: python3, python, py -3)'))
Check 'the message says why' $true ($message.Contains('hybrid release signature'))
Check 'the message gives the link' $true ($message.Contains('https://www.python.org/downloads/'))
Check 'the message gives the package command' $true ($message.Contains('winget install Python.Python.3'))
Check 'the message says that nothing was installed' $true ($message.Contains('nothing was downloaded, nothing was installed'))
$env:CT_AGENT_PYTHON = 'C:\no-such-python.exe'
Check 'a Python that does not exist is not found' $true ($null -eq (Find-Python))
Check 'the message names the Python that was looked for' $true ((Get-PythonMissingMessage 'x').Contains('C:\no-such-python.exe'))
$env:CT_AGENT_VERIFIER = $savedEnv.V; $env:CT_AGENT_ALLOW_CLASSIC_RELEASE = $savedEnv.C; $env:CT_AGENT_PYTHON = $savedEnv.P

if ($script:Fail) { Write-Host 'FAIL: setup.ps1 release selection regressed' -ForegroundColor Red; exit 1 }
Write-Host 'PASS: setup.ps1 selects the release and the asset as documented'
