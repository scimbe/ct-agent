#Requires -Version 5
<#
Tests for scripts/setup.ps1's handling of a release from before the hybrid signature
(ct-agent#349): its .sha256 comes from the same place as the binary, so it is no authenticity.
The signed release-manifest.json is verified with OpenSSL >= 3 (as setup.sh does), and without
one the install is refused unless CT_AGENT_UPDATE_SKIP_VERIFY is set. "0", "false" and an empty
value are not an opt-out. Runs Install-Binary in a child pwsh against a directory standing in
for the release (Invoke-WebRequest and Get-ReleaseText replaced), signed with a throwaway key.

  pwsh -File scripts/tests/test-setup-ps1-release-signature.ps1     (needs openssl >= 3 on PATH)
#>

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$Setup = Join-Path $RepoRoot 'scripts' 'setup.ps1'
$script:Fail = $false
$pwshExe = (Get-Process -Id $PID).Path

function Check($desc, $expected, $actual) {
  if ($expected -ne $actual) {
    Write-Host "FAIL: $desc (expected [$expected], got [$actual])" -ForegroundColor Red
    $script:Fail = $true
  } else {
    Write-Host "ok: $desc"
  }
}

$ossl = Get-Command openssl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $ossl -or -not ((& $ossl.Source pkeyutl -help 2>&1 | Out-String) -match '-rawin')) {
  Write-Host 'SKIP: needs OpenSSL >= 3 on PATH'; exit 0
}
$openssl = $ossl.Source

# --- Test-Truthy: the same values as setup.sh --------------------------------------------
. $Setup
foreach ($v in @('1', 'true', 'yes', 'on')) { Check "'$v' is set" $true (Test-Truthy $v) }
foreach ($v in @('0', 'false', 'no', 'off', '', 'YES', 'True', ' 1', '10')) { Check "'$v' is not set" $false (Test-Truthy $v) }
Check '$null is not set' $false (Test-Truthy $null)

# --- a signed mirror ---------------------------------------------------------------------
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-agent-sigtest-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$asset = 'ct-agent-windows-x86_64.exe'
function New-Key([string]$name) {
  $pem = Join-Path $work "$name.pem"
  & $openssl genpkey -algorithm ed25519 -out $pem 2>$null
  $der = Join-Path $work "$name.pub.der"
  & $openssl pkey -in $pem -pubout -outform DER -out $der 2>$null
  $bytes = [System.IO.File]::ReadAllBytes($der)
  return @{ Pem = $pem; Hex = (($bytes[($bytes.Length - 32)..($bytes.Length - 1)] | ForEach-Object { $_.ToString('x2') }) -join '') }
}
$release = New-Key 'release'
$other = New-Key 'other'

function New-Mirror([string]$name, [string]$body, $key, [string]$digestOverride) {
  $dir = Join-Path $work $name
  New-Item -ItemType Directory -Path $dir | Out-Null
  $file = Join-Path $dir $asset
  [System.IO.File]::WriteAllText($file, $body)
  $digest = (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant()
  [System.IO.File]::WriteAllText("$file.sha256", "$digest  $asset`n")
  if ($digestOverride) { $digest = $digestOverride }
  $manifest = Join-Path $dir 'release-manifest.json'
  [System.IO.File]::WriteAllText($manifest, "{`"assets`":{`"$asset`":`"$digest`"},`"created_at`":1,`"schema`":1,`"tag`":`"v9.9.9`"}")
  $sig = Join-Path $dir 'sig.bin'
  & $openssl pkeyutl -sign -inkey $key.Pem -rawin -in $manifest -out $sig 2>$null
  [System.IO.File]::WriteAllText((Join-Path $dir 'release-manifest.sig'), [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($sig)))
  Remove-Item $sig
  return $dir
}
$good = New-Mirror 'good' 'good' $release $null
$forged = New-Mirror 'forged' 'evil' $other $null
$swapped = New-Mirror 'swapped' 'evil' $release ('0' * 64)
$unsigned = New-Mirror 'unsigned' 'good' $release $null
Remove-Item (Join-Path $unsigned 'release-manifest.sig')

# The driver runs Install-Binary in a child process (a refusal is `exit 1`).
$driver = Join-Path $work 'driver.ps1'
@'
param([string]$Mirror, [string]$Setup, [string]$NoOpenSsl)
. $Setup
$script:Arch = 'x86_64'
$script:Version = $null
$script:ReleaseBase = 'https://mirror.invalid'
function Get-ReleaseText([string]$url) {
  $f = Join-Path $Mirror (Split-Path $url -Leaf)
  if (Test-Path -LiteralPath $f) { return [System.IO.File]::ReadAllText($f) } else { return $null }
}
function Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing) Copy-Item -LiteralPath (Join-Path $Mirror (Split-Path $Uri -Leaf)) -Destination $OutFile }
if ($NoOpenSsl -eq '1') { function Find-OpenSsl { return $null } }
Install-Binary
'@ | Set-Content -Path $driver

# Run <name> <mirror> <noopenssl 0|1> <env hashtable> -> $script:out, $script:rc, $script:dir
function Run-Install($mirror, $noOpenSsl, $envVars) {
  $script:dir = Join-Path $work ("run-" + [System.Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $script:dir | Out-Null
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $pwshExe
  foreach ($a in @('-NoProfile', '-File', $driver, '-Mirror', $mirror, '-Setup', $Setup, '-NoOpenSsl', $noOpenSsl)) { $psi.ArgumentList.Add($a) }
  $psi.WorkingDirectory = $script:dir
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
  foreach ($k in @('CT_AGENT_UPDATE_SKIP_VERIFY', 'CT_AGENT_ALLOW_CLASSIC_RELEASE', 'CT_AGENT_RELEASE_PUBKEY', 'CT_AGENT_VERIFIER')) { $psi.Environment.Remove($k) | Out-Null }
  $psi.Environment['CT_AGENT_ALLOW_CLASSIC_RELEASE'] = '1'
  $psi.Environment['CT_AGENT_RELEASE_PUBKEY'] = $release.Hex
  foreach ($k in $envVars.Keys) { $psi.Environment[$k] = [string]$envVars[$k] }
  $p = [System.Diagnostics.Process]::Start($psi)
  $so = $p.StandardOutput.ReadToEnd(); $se = $p.StandardError.ReadToEnd()
  $p.WaitForExit()
  $script:rc = $p.ExitCode; $script:out = "$so$se"
}
function Expect-Installed($desc, $body) {
  $exe = Join-Path $script:dir 'ct-agent.exe'
  $ok = ($script:rc -eq 0) -and (Test-Path $exe) -and ([System.IO.File]::ReadAllText($exe) -eq $body)
  Check $desc $true $ok
  if (-not $ok) { Write-Host $script:out }
}
function Expect-Refused($desc, $text) {
  $ok = ($script:rc -ne 0) -and -not (Test-Path (Join-Path $script:dir 'ct-agent.exe')) -and -not (Test-Path (Join-Path $script:dir 'ct-agent.download.exe')) -and $script:out.Contains($text)
  Check $desc $true $ok
  if (-not $ok) { Write-Host "rc=$($script:rc) $($script:out)" }
}

Run-Install $good 0 @{}
Expect-Installed 'a classic release with a verifying Ed25519 manifest installs (OpenSSL found)' 'good'
Check 'it says the signature was verified' $true $script:out.Contains('release signature verified')

Run-Install $forged 0 @{}
Expect-Refused 'a manifest signed by another key is refused' 'does not verify against the pinned release key'
Run-Install $swapped 0 @{}
Expect-Refused 'a binary + .sha256 swapped behind the signed manifest is refused' "does not list $asset with this digest"
Run-Install $unsigned 0 @{}
Expect-Refused 'a release without release-manifest.sig is refused' 'no release-manifest.sig'
Run-Install $forged 0 @{ CT_AGENT_UPDATE_SKIP_VERIFY = '0' }
Expect-Refused "a forged release with CT_AGENT_UPDATE_SKIP_VERIFY='0' is still refused" 'does not verify against the pinned release key'

# Without a usable OpenSSL
Run-Install $good 1 @{}
Expect-Refused 'no OpenSSL: refused, naming the opt-out' 'CT_AGENT_UPDATE_SKIP_VERIFY=1'
foreach ($off in @('0', 'false', 'no', 'off', '', 'YES')) {
  Run-Install $good 1 @{ CT_AGENT_UPDATE_SKIP_VERIFY = $off }
  Expect-Refused "no OpenSSL: CT_AGENT_UPDATE_SKIP_VERIFY='$off' is not an opt-out" 'no OpenSSL >= 3 found'
}
foreach ($on in @('1', 'true', 'yes', 'on')) {
  Run-Install $good 1 @{ CT_AGENT_UPDATE_SKIP_VERIFY = $on }
  Expect-Installed "no OpenSSL: CT_AGENT_UPDATE_SKIP_VERIFY='$on' installs on the checksum alone" 'good'
  Check "  ... with a warning" $true $script:out.Contains('NOT verified')
}
# The classic opt-in itself: "0" does not allow a release without a hybrid manifest.
Run-Install $good 0 @{ CT_AGENT_ALLOW_CLASSIC_RELEASE = '0' }
Expect-Refused "CT_AGENT_ALLOW_CLASSIC_RELEASE='0' does not allow a classic release" 'release-manifest.hybrid'

Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
if ($script:Fail) { Write-Host 'FAIL: setup.ps1 classic-release verification regressed' -ForegroundColor Red; exit 1 }
Write-Host 'PASS: setup.ps1 never installs a classic release on a same-origin checksum without an explicit opt-out'
