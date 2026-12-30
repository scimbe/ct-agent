#Requires -Version 5
<#
.SYNOPSIS
  ct-agent guided setup (Windows) -- a richer, optional alternative to the portal's
  thin `irm | iex` one-liner (CADS-Tunnel's /install.ps1). Checks your environment,
  walks you through a .env file, optionally grabs a starter template, installs +
  onboards the agent (directly on this host, or as a Docker container), then
  reports your tunnel's certificate tier (Rot/Gelb/Grün) and the commands you need
  to stop/reset it or go from Gelb to Grün.

.EXAMPLE
  ./scripts/setup.ps1                  # direct-host install (asks to confirm)
  ./scripts/setup.ps1 -Docker           # run as a Docker container instead
  ./scripts/setup.ps1 -Yes              # skip the sandbox-warning confirmation
  ./scripts/setup.ps1 -Template         # also fetch the starter site template
  ./scripts/setup.ps1 -Green            # push straight through to Grün (own cert)
  ./scripts/setup.ps1 -ClientOnly       # just install ct-agent.exe (no .env, no serving agent)
  ./scripts/setup.ps1 -Version V        # install exactly release V instead of the latest one
                                        # (also a candidate, e.g. 0.9.0-ctwrap.rc.1 for ct-wrap)

  Without -Version the latest release is installed. A candidate is never the latest release:
  it is installed only when it is named here or by `ct-agent update --version V`.

.NOTES
  Env override: $env:CT_RELEASE_BASE (default: this repo's GitHub releases).
#>
[CmdletBinding()]
param(
  [switch]$Docker,
  [switch]$Yes,
  [switch]$Template,
  [switch]$Green,
  [switch]$ClientOnly,
  [string]$Version
)

$ErrorActionPreference = 'Stop'

$ReleaseBase = if ($env:CT_RELEASE_BASE) { $env:CT_RELEASE_BASE } else { 'https://github.com/scimbe/ct-agent/releases/latest/download' }
$Mode = if ($Docker) { 'docker' } else { 'direct' }

# The directory of release `version` under `root`. The value becomes a URL path segment: only
# the shape of a release version is accepted (MAJOR.MINOR.PATCH, optionally -PRE of letters,
# digits and dots). Throws on anything else. \z, not $: in .NET $ also matches before a final
# newline (#1182).
function Resolve-ReleaseBase([string]$version, [string]$root) {
  $v = $version.Trim()
  if ($v.StartsWith('v')) { $v = $v.Substring(1) }
  if ($v -cnotmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]{1,32}(\.[0-9A-Za-z]{1,32})*)?\z') {
    throw "-Version '$version' is not a release version (expected MAJOR.MINOR.PATCH, optionally with a pre-release part such as 0.9.0-ctwrap.rc.1)"
  }
  return @{ Version = $v; Base = "$($root.TrimEnd('/'))/v$v" }
}
$StateDir = if ($env:CT_AGENT_STATE_DIR) { $env:CT_AGENT_STATE_DIR } else { Join-Path (Get-Location) '.ct-agent-state' }
$PidFile = Join-Path (Get-Location) 'ct-agent.pid'

function Log($msg)  { Write-Host "==> $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!] $msg" -ForegroundColor Yellow }
function Die($msg)  { Write-Host "error: $msg" -ForegroundColor Red; exit 1 }

# Which release asset this machine runs: ct-agent-windows-<arch>.exe.
function Get-AssetArch([string]$processorArchitecture) {
  switch ($processorArchitecture) {
    'AMD64'   { return 'x86_64' }
    'ARM64'   { return 'aarch64' }
    'x86'     { return 'i686' }
    default   { return $null }
  }
}

function Initialize-Release {
  if ($script:VersionGiven) {
    if ($Mode -eq 'docker') { Die '-Version selects a release binary; the Docker image is built from the latest release (-Docker cannot be combined with it)' }
    if ($env:CT_RELEASE_BASE) { Die '-Version and CT_RELEASE_BASE both name where to download from; give one (CT_AGENT_RELEASE_ROOT moves the root that -Version resolves under)' }
    $root = if ($env:CT_AGENT_RELEASE_ROOT) { $env:CT_AGENT_RELEASE_ROOT } else { 'https://github.com/scimbe/ct-agent/releases/download' }
    try { $resolved = Resolve-ReleaseBase $Version $root } catch { Die $_.Exception.Message }
    $script:ReleaseBase = $resolved.Base
    $script:Version = $resolved.Version
  }
  if ($ClientOnly -and ($Docker -or $Template -or $Green)) {
    Die '-ClientOnly installs just the CLI binary; it cannot be combined with -Docker/-Template/-Green'
  }
}
$script:VersionGiven = $PSBoundParameters.ContainsKey('Version')

# --- 1. environment check ------------------------------------------------------
function Test-Environment {
  Log "checking your environment"
  $script:Arch = Get-AssetArch $env:PROCESSOR_ARCHITECTURE
  if (-not $script:Arch) { Die "unsupported architecture '$($env:PROCESSOR_ARCHITECTURE)'" }
  Ok "arch: $($script:Arch)"

  if ($Mode -eq 'docker') {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
      Die "docker not found -- install Docker Desktop (https://docs.docker.com/get-docker/) and re-run with -Docker"
    }
    Ok "docker present"
  }
}

# --- 2. mode select + sandbox warning -------------------------------------------
function Confirm-Mode {
  # Printed on every run, whichever mode (scimbe/ct-agent#183, decision B3): there is no
  # Binary-manifest sandbox on Windows and no supported unsandboxed mode, so the agent
  # refuses binary manifests here fail-closed. Single quotes on purpose: no backtick
  # escapes, no interpolation.
  Warn 'Windows: binary manifests are NOT supported -- ct-agent manifest activate refuses them'
  Warn '(fail-closed, decision B3, scimbe/ct-agent#183). Compose manifests (Docker Desktop) and'
  Warn 'ct-agent manifest plan work as usual; ct-agent doctor sandbox explains this host''s state.'
  if ($Mode -eq 'docker') { Log "mode: Docker container (recommended isolation)"; return }
  Log "mode: direct install on this host"
  Warn "ct-agent is a network-facing process that will run directly on this machine."
  Warn "It's designed to run inside an isolated environment (a VM, a container, or a"
  Warn "dedicated host) -- not on a machine holding data/credentials you wouldn't want"
  Warn "reachable if this agent were ever compromised. Prefer -Docker if unsure."
  if ($Yes) { Ok "proceeding (-Yes)"; return }
  $reply = Read-Host "Continue with a direct-host install? [y/N]"
  if ($reply -notmatch '^(y|yes)$') { Die "aborted" }
  Ok "confirmed"
}

# --- 3. .env handling -----------------------------------------------------------
$EnvTemplate = @'
# ct-agent tunnel config -- get these values from your tunnel's page on
# the portal (Install button), then re-run ./scripts/setup.ps1.
#
# Preferred: a single short-lived bootstrap token (never touches disk/history
# beyond this file); the script redeems it for real credentials server-side.
CT_BOOTSTRAP=

# Alternative to CT_BOOTSTRAP: the two tokens it would have redeemed into.
#CT_AGENT_JOIN_TOKEN=
#CT_AGENT_TOKEN=

# Your control plane (the portal's own URL).
CT_AGENT_CP_URL=https://bunsenbrenner.org

# The hostname the portal assigned (or you configured) for this tunnel.
CT_AGENT_HOSTNAME=

# Where your own site/service is actually running, and how ct-agent should
# forward to it. tcp+host:port for a plain backend; while your tunnel is
# Gelb, this origin must serve PLAIN HTTP (not TLS) -- see the Gelb->Gruen
# note this script prints after onboarding.
CT_AGENT_ORIGIN=127.0.0.1:8080
CT_AGENT_ORIGIN_PROTO=tcp
'@

function Import-DotEnv {
  Log "checking for .env"
  if (Test-Path .env) {
    Ok ".env found"
    Get-Content .env | Where-Object { $_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$' } | ForEach-Object {
      $name = $Matches[1]; $value = $Matches[2]
      if ($name -and -not $name.StartsWith('#')) {
        Set-Item -Path "env:$name" -Value $value
      }
    }
  } elseif ($env:CT_BOOTSTRAP -or ($env:CT_AGENT_JOIN_TOKEN -and $env:CT_AGENT_TOKEN)) {
    # Real gap found live (help.bunsenbrenner.org sandbox-instructions work,
    # mirrors the identical setup.sh fix): a genuine one-liner ($env:CT_BOOTSTRAP=...;
    # irm ... | iex, matching the portal's own rendered command in installer.rs's
    # install_one_liner_bootstrap) could never actually complete non-interactively --
    # this gate unconditionally demanded a real .env FILE on disk even when the one
    # secret that actually matters was already sitting right there in the process
    # environment. Every other required var is still validated by the `missing`
    # check below regardless of source.
    Ok "no .env file, but a real bootstrap/join token is already set in the environment -- proceeding without one"
  } else {
    Warn ".env not found in $(Get-Location)"
    Set-Content -Path .env.example -Value $EnvTemplate -NoNewline
    Warn "wrote .env.example -- copy it to .env, fill in the values from your portal"
    Warn "tunnel page, then re-run this script. Stopping here."
    exit 1
  }

  if ($env:CT_BOOTSTRAP) {
    Log "redeeming CT_BOOTSTRAP server-side"
    if (-not $env:CT_AGENT_CP_URL) { Die "set CT_AGENT_CP_URL in .env" }
    try {
      $resp = Invoke-RestMethod -Method Post -Uri "$($env:CT_AGENT_CP_URL.TrimEnd('/'))/bootstrap/redeem" `
        -ContentType 'application/json' -Body (ConvertTo-Json @{ token = $env:CT_BOOTSTRAP })
    } catch {
      Die "bootstrap redeem failed -- the token may be expired/already used"
    }
    $bundle = $resp.secret
    if ($bundle -match 'CT_JOIN_TOKEN=([^;]*)')  { $env:CT_AGENT_JOIN_TOKEN = $Matches[1] }
    if ($bundle -match 'CT_AGENT_TOKEN=([^;]*)') { $env:CT_AGENT_TOKEN     = $Matches[1] }
    Ok "bootstrap redeemed"
    # ct-agent#346: CT_BOOTSTRAP is single-use. Leaving a spent one in .env made
    # every later run (a reboot, a retry, -Green) die at the redeem step above
    # with a misleading "expired/already used" error. Replace it with the
    # tokens it just redeemed into, so a re-run against this same .env reads
    # real, reusable credentials instead of re-spending nothing.
    if (Test-Path .env) {
      $lines = Get-Content .env | Where-Object { $_ -notmatch '^CT_BOOTSTRAP=' }
      $lines += "CT_AGENT_JOIN_TOKEN=$env:CT_AGENT_JOIN_TOKEN"
      $lines += "CT_AGENT_TOKEN=$env:CT_AGENT_TOKEN"
      Set-Content -Path .env -Value $lines
    }
  }

  $missing = @()
  foreach ($v in 'CT_AGENT_CP_URL','CT_AGENT_HOSTNAME','CT_AGENT_ORIGIN') {
    if (-not (Get-Item "env:$v" -ErrorAction SilentlyContinue).Value) { $missing += $v }
  }
  if (-not $env:CT_AGENT_JOIN_TOKEN) { $missing += 'CT_AGENT_JOIN_TOKEN (or CT_BOOTSTRAP)' }
  if (-not $env:CT_AGENT_TOKEN)      { $missing += 'CT_AGENT_TOKEN (or CT_BOOTSTRAP)' }
  if ($missing.Count -gt 0) {
    Warn "missing/blank in .env: $($missing -join ', ')"
    Die "fill these in and re-run"
  }
  Ok "required variables present"

  # Deployment-wide defaults ct-agent needs but a customer wouldn't usually set by
  # hand. Missing CT_AGENT_EDGE_CERT_URL in particular makes the agent hang
  # forever, not just error, so this is defaulted rather than left optional.
  if (-not $env:CT_AGENT_MODE)          { $env:CT_AGENT_MODE = 'browser' }
  if (-not $env:CT_AGENT_EDGE_CERT_URL) { $env:CT_AGENT_EDGE_CERT_URL = $env:CT_AGENT_CP_URL }
  # ct-agent itself defaults CT_AGENT_ORIGIN_PROTO to tcp when unset (config.rs) --
  # this was wrongly required above (pre-dating this default in the .env template,
  # and absent from the portal's own generated .env snippet), breaking any .env
  # without an explicit CT_AGENT_ORIGIN_PROTO line. Match the binary's own default
  # instead of hard-requiring it -- parity with setup.sh's identical fix.
  if (-not $env:CT_AGENT_ORIGIN_PROTO)  { $env:CT_AGENT_ORIGIN_PROTO = 'tcp' }
  # A fresh CT_AGENT_ID every run would break restore: ct-agent's onboard_or_restore
  # only reuses persisted identity/tenant when CT_AGENT_ID matches the "agent" file
  # written at onboard time -- otherwise it silently falls through to re-onboarding
  # with the (already single-use-spent) join token and the background process dies
  # on a 409, right after this script's own "already onboarded" line claimed
  # success. Found live testing setup.sh's Linux twin; fixed here too for parity.
  if (-not $env:CT_AGENT_ID) {
    $agentFile = Join-Path $StateDir 'agent'
    if (Test-Path $agentFile) {
      $env:CT_AGENT_ID = (Get-Content $agentFile -Raw).Trim()
    } else {
      $env:CT_AGENT_ID = "agent-$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())-$PID"
    }
  }
  # ct-agent defaults this to /shared/capability.bin -- a path from CADS-Tunnel's
  # own docker-compose shared volume that doesn't exist on a customer's machine.
  # Without overriding it, onboarding fails right after fetching the edge cert.
  if (-not $env:CT_AGENT_CAPABILITY_OUT) { $env:CT_AGENT_CAPABILITY_OUT = Join-Path $StateDir 'capability.bin' }
  if (-not $env:CT_AGENT_EDGE) {
    try {
      # /network-info returns just the port ({"mesh_edge_port":4433,...}), not a
      # host:port string -- the host is the same one CT_AGENT_CP_URL points at.
      $ni = Invoke-RestMethod -Uri "$($env:CT_AGENT_CP_URL.TrimEnd('/'))/network-info"
      $edgeHost = ([uri]$env:CT_AGENT_CP_URL).Host
      if ($ni.mesh_edge_port -and $edgeHost) { $env:CT_AGENT_EDGE = "${edgeHost}:$($ni.mesh_edge_port)" }
    } catch { }
    if (-not $env:CT_AGENT_EDGE) { Die "could not determine CT_AGENT_EDGE automatically -- set it in .env (host:port of the mesh edge)" }
  }
  # ct-agent reads/writes its bound-identity state here but doesn't create the
  # directory itself -- onboarding fails on a fresh checkout otherwise.
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  $env:CT_AGENT_STATE_DIR = $StateDir
}

# --- 4. optional template -------------------------------------------------------
function Install-Template {
  if (-not $Template) { return }
  Log "fetching the starter site template"
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-template-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  try {
    $zip = Join-Path $tmp 'template.zip'
    # No hash pin on purpose: a self-hosted control plane serves its own template, so there is no
    # single digest to compare with. The archive is treated as untrusted instead (Expand-TemplateZip).
    try {
      Invoke-WebRequest -Uri "$($env:CT_AGENT_CP_URL.TrimEnd('/'))/downloads/hello-world-pipeline.zip" -OutFile $zip -UseBasicParsing
    } catch {
      Warn "template download failed -- skipping"
      return
    }
    try { Expand-TemplateZip -Zip $zip -Destination 'template' } catch { Warn "template not installed: $($_.Exception.Message)" }
  } finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  }
}

# Unpack an untrusted template archive into $Destination:
#  * every entry is checked first: an absolute or drive path, a `..` component, a control
#    character or a symlink refuses the whole archive (nothing is written);
#  * entries are extracted into a fresh temp directory, never straight into $Destination;
#  * only regular files are then moved over, and a file that already exists there with different
#    content is kept, not overwritten (a warning names it).
function Expand-TemplateZip([string]$Zip, [string]$Destination) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $stage = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-template-stage-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  # Windows PowerShell expands an 8.3 name in %TEMP% (C:\Users\LONGNA~1) in GetFullPath below; take
  # the same form here, or the containment check would refuse every entry for such an account.
  $stage = [System.IO.Path]::GetFullPath($stage)
  try {
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
    try {
      $files = @()
      foreach ($e in $archive.Entries) {
        $name = $e.FullName
        if ($name -match '[\x00-\x1f]') { throw "an entry name has control characters" }
        $norm = $name.Replace('\', '/')
        if ($norm.StartsWith('/') -or $norm -match '^[A-Za-z]:' -or [System.IO.Path]::IsPathRooted($name)) { throw "unsafe entry name ($name)" }
        if (@($norm.Split('/')) -contains '..') { throw "unsafe entry name ($name)" }
        # Unix mode in the high 16 bits of the external attributes: S_IFLNK is 0xA000.
        if ((($e.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw "the archive contains a symlink ($name)" }
        if ($norm.EndsWith('/')) { continue }
        $target = [System.IO.Path]::GetFullPath((Join-Path $stage $norm))
        if (-not $target.StartsWith($stage + [System.IO.Path]::DirectorySeparatorChar)) { throw "unsafe entry name ($name)" }
        New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent) | Out-Null
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $false)
        $files += $norm
      }
    } finally { $archive.Dispose() }
    if ((Test-Path $Destination) -and ((Get-Item $Destination -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw "$Destination is a link -- refusing to unpack into it"
    }
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $placed = 0; $kept = 0
    foreach ($rel in $files) {
      $src = Join-Path $stage $rel
      $dst = Join-Path $Destination $rel
      # No directory on the way may be a link that was already there.
      $blocked = $false
      $dir = Split-Path $dst -Parent
      while ($dir -and ($dir.Length -gt $Destination.Length)) {
        if ((Test-Path $dir) -and ((Get-Item $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { $blocked = $true; break }
        $dir = Split-Path $dir -Parent
      }
      if ($blocked -or ((Test-Path $dst) -and ((Get-Item $dst -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        Warn "kept $dst (a link is in the way)"; $kept++; continue
      }
      if (Test-Path $dst) {
        if ((Get-FileHash $src -Algorithm SHA256).Hash -ne (Get-FileHash $dst -Algorithm SHA256).Hash) {
          Warn "kept your existing $dst (the template's version was not written)"; $kept++
        }
        continue
      }
      New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
      Move-Item -LiteralPath $src -Destination $dst
      $placed++
    }
    Ok "template unpacked into $Destination ($placed files written, $kept kept as they were)"
  } finally {
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
  }
}

# --- 5. install + onboard --------------------------------------------------------
# The text of a small release file, or $null if the release does not publish it.
function Get-ReleaseText([string]$url) {
  try {
    $content = (Invoke-WebRequest -Uri $url -UseBasicParsing).Content
    if ($content -is [byte[]]) { $content = [System.Text.Encoding]::ASCII.GetString($content) }
    return [string]$content
  } catch {
    return $null
  }
}

# Compare two release versions (MAJOR.MINOR.PATCH[-PRE], an optional leading v): -1, 0 or 1. A
# pre-release is older than its release; pre-release parts compare part by part, numbers as
# numbers and numbers below words -- the order `ct-agent update` uses.
function Compare-ReleaseVersion([string]$a, [string]$b) {
  function Compare-Id([string]$x, [string]$y) {
    $nx = $x -match '^[0-9]+$'; $ny = $y -match '^[0-9]+$'
    if ($nx -and $ny) { return ([System.Numerics.BigInteger]::Parse($x)).CompareTo([System.Numerics.BigInteger]::Parse($y)) }
    if ($nx) { return -1 }
    if ($ny) { return 1 }
    return [Math]::Sign([string]::CompareOrdinal($x, $y))
  }
  $a = $a.TrimStart('v'); $b = $b.TrimStart('v')
  $ca, $pa = $a -split '-', 2; $cb, $pb = $b -split '-', 2
  $xa = @($ca -split '\.'); $xb = @($cb -split '\.')
  $n = [Math]::Max($xa.Count, $xb.Count)
  for ($i = 0; $i -lt $n; $i++) {
    $r = Compare-Id $(if ($i -lt $xa.Count) { $xa[$i] } else { '0' }) $(if ($i -lt $xb.Count) { $xb[$i] } else { '0' })
    if ($r -ne 0) { return [Math]::Sign($r) }
  }
  if (-not $pa -and -not $pb) { return 0 }
  if (-not $pa) { return 1 }
  if (-not $pb) { return -1 }
  $ya = @($pa -split '\.'); $yb = @($pb -split '\.')
  $m = [Math]::Min($ya.Count, $yb.Count)
  for ($i = 0; $i -lt $m; $i++) {
    $r = Compare-Id $ya[$i] $yb[$i]
    if ($r -ne 0) { return [Math]::Sign($r) }
  }
  return [Math]::Sign($ya.Count - $yb.Count)
}

# R2-2: without -Version the release is whatever "latest" answers when the download runs, and a
# validly signed OLDER release is a good answer for whoever serves the mirror. A bare install
# therefore does not go back: if .\ct-agent.exe is already here and the manifest names an older
# version, it is refused (a message, or $null). -Version names a release on purpose and is always
# allowed; $env:CT_AGENT_ALLOW_DOWNGRADE = '1' is the same decision for a bare install. It reads
# data only, so it runs before the signature check: a forged "older" can only make it refuse.
function Get-OlderThanInstalledMessage([string[]]$manifestLines) {
  if ($script:Version) { return $null }
  if ($env:CT_AGENT_ALLOW_DOWNGRADE -imatch '^(1|true|yes|on)$') { return $null }
  $installed = Join-Path (Get-Location) 'ct-agent.exe'
  if (-not (Test-Path $installed)) { return $null }
  $out = & $installed --version 2>$null
  $have = if ("$out" -match '^ct-agent ([0-9][0-9A-Za-z.+-]*)') { $Matches[1] } else { $null }
  $want = $null
  foreach ($l in $manifestLines) { if ($l -match '^version ([0-9][0-9A-Za-z.+-]*)\s*$') { $want = $Matches[1]; break } }
  if (-not $have -or -not $want) { return $null }
  if ((Compare-ReleaseVersion $want $have) -ge 0) { return $null }
  return "the latest release answers v$want, but ct-agent $have is installed here: not going back to an older release (install it on purpose with -Version $want, or set CT_AGENT_ALLOW_DOWNGRADE=1)"
}

# Download the release asset of this machine, check it, and put it in place as .\ct-agent.exe.
#  1. It must hash to its published <asset>.sha256 (always).
#  2. The hybrid manifest (release-manifest.hybrid: every asset's size and digest under an
#     Ed25519 AND an ML-DSA-65 signature) must be there, must list this download with exactly
#     its size and digest, and its two signatures must verify against the key pinned below.
#     They are checked by this script's own verifier (scripts/ct-release-verify.py, carried
#     below, run with Python 3) or by a ct-agent already on this machine
#     ($env:CT_AGENT_VERIFIER) -- never by the file that was just downloaded. Without a
#     checker the install is refused: there is no "checksum only".
#     $env:CT_AGENT_ALLOW_CLASSIC_RELEASE = '1' (or true/yes/on; "0" is not set) installs a
#     release from before the hybrid signature, but only if its Ed25519 release-manifest.json
#     verifies (OpenSSL >= 3, on PATH or Git for Windows'); without one, or with a failing
#     signature, it is refused unless $env:CT_AGENT_UPDATE_SKIP_VERIFY is truthy as well.
$ReleaseHybridPubkeys = '01b6f74cea93e9e515708cc932051f9e553db9871135b79bc11c59792cc8f600acb54bf921da5da03c13f652104756d256d2fa751574f01a09b1c1a20dafec7d82ea243507c153036c858e0d61030ce684719f6b1f6ac60fac9c13ada4d021dfbd5573e22af3e03dc7a0b37752afcd44d3514c8f3f3652a96a881a843dd2b47227863da4cab05f777afb45daae47ae33235877ab2888d34be6c40b28c1ea2f4931331165e438d7ae4b88b443c44fd991f7c2946e3ee172bb043d60c87878b51fddb40e9fa428b65f68d7f2b54d58577bff871c085d6a688684a24162274a9f82e5cea5e2a639db5ca48627111de651f3e6e83199a1940a3e64a8a0219c7ccbef3e73278b5d36abda9b9e3c9fd9a2a510b7cc9dc2758569688f03956f03099aef3a3c047dbb165870c5900651ac873d8d80d159a4ba406af5a39cf05203075d7890b4e4a40853d1abc1d3f1021c4f7ceccaced8392b81ff73d45a70d17371bdea4db41522e55f71216b1b794f2eab4be6f1f96e72a92d71c646bc0761b7b47a8b62289e3bfe962d763c8b85eea5a936869446b18ae75306e2fe5be39b4c5ad4f994467b1a0e775cf1824a44dd2c083e7e1e916ccd4dc9753f9002d99c1a035ec0383f3a5d7f25605c16a4a88f58734a5e1f51f491dcd34141aea037fa7cec577daa4a962203220509fa3d231ae4aa3fdbad1b4cc6a2579c6bf184571af636b9f793fcd6bfe2ebf28835e83cdf20e59e0bf468a252154e0ba8bca9bedacba5bf781c5676aaef7738a971cac20154d4083b556061e44afa54a8488632fe560c061f07ed3c83408afd4bc4078f0288560e79db4e21fe3e1b34826f9357464cd5cf6f53b0ebbdc59ff643dd5a8c357119bbad90af027efaab286317eb7ad99121107a7d08e4a1cc14ba65290a2770eed8346cca7fca74c7fce8c405fc65b02169531e3533fc5d99caeeffe47e4a81719cf1df6f6e58d988d7f1a3a295f7c431ed6893978e5145e7b416178328ca1e94b9af7d201c04bdbf3baa4faf8257a8c2137bd216272eb0c1fb9409129bd2c69451f9947e4342ba4cfd64d76f8edccba23b83df8d2bb55fd53ee246bbc35849b02606cd957111a9828785220e94218c24502548a820563e83dcdf75c3b5ffed61ba3e541c946babc4413a14a75866446e67926725a94ab1c7b8290ad0c0eb59c7b8089ae3f30eac9db072659f95767f1b85eee16237b15d673d514376b7a0b6a734d37ea4d657d8b59dddb7e1fbdb035139cb97ff0bd887a45e87523a1f103a1c4239771df933499535009df37d8cbdf2f619baef6647fae7d092623ce301586d9fe63afbd46a16bc27bc194fb81f814253500c3836ad513cf207e1a96e17b98fe853daaf990eae5847ce0360294faf71a698e4cfc971f79ca0ef3a40df8d87e7d43e85f9d386ff51799198523ae6b7ff69be9ceeebfb13f5624881cd1e3df8f61737238b81a947736d068fee58061dc3760f3157f4c3ae5e705563b4748c87a2227313d379f3e279641b98909f308d386158d6c52c01beffad43f2fdb6ae87fc80254ab64fb8010c25b539ee54d0280608f54b2d2880cdf2aa26fefc60164538a8ede413ac421c0d1dedfa2d773e3eb1e2eed9bd698c71773e8606c1ab7c11e23a6fe200023c7ff74a4748b847c5f5742de5e14e9c41fc1ecfb3bf30f57ac7604ca171f7654a7b46c0e3fc139eb2f6e9d81b71510bca9f0d462daa88b286eeb197e29c226f666d7a5e49c47c12e11237ffaa3b3248ccb3f2855425c44eff4a20023a5033e7d081791cf258fc194a55d8c186958480407d88f8015fc55c2a31846cacace60fb44340333e8b78028adbaff6112029145dc096d8f6cb3929c9fa97b02db0ac7f27a9e6771e4d86f38fa3798168cd72da2be0e2d7514777974f2533edb1027c2bfb1b78b670f522f8d5066b1504444d97cbccc2ae7ef8fbc7c33270f7f5f0f693f960e39aa70f95755443a467c721b260ac15dc85c3789248a78d3e6a2f014463dda402724fcd5e3910ec1108ae11fd4e5cfd2b95918c387dbcf56f99e04b81cf00afedd61762b9759a32ed8d4974e19e9f108f2d7404e804b428769212b56193c505661464f949090d679890e6383a95701e042b6429dca6b9cbcc15f8484a2c1b70f3df708e8e170e678b5c29ee6efa6c117a755cc36e0b9eb32dcd4240f92b6aaef290310ab558dd5e779329fd6d3328ce4d9ae5a9c5e8548b7b2b9d94c55a7bb0c718c1a035d55d45d189f05c8601197da9a8a5f8b7d3a56610908d2f60d965310b338075fd18c721a80a1cf4955b705a335a37916531e94c321d77b940abf29bfdda20a0d718f0124ad03f511afa70d924d4835b9bdab7232edbc26666f5b50149adc3cb56b9786462ae7181739b2f144b6607147b8c19cb98a831c71d63a07fad8c3f8b1ed9423aa0e25fcf6897fb5cc5c76128fc89a6198dd001dc42821829a3a5718785798831a1278de7c77c7b8058e8c39928418bb0fd7f0d4e7c355697eed2f461a88ab1e5ca3e820578de1c4f9a63683b9e8e9c924adbec1dd8c73bf661fd9c12ee01bc8010ce423a9f26f78544a11fd5bd763aaaadaf04bdadd1cd3a1e899db0693601c9d676cd63867c8034dc5ca705656532e10bb45bc081f4d70084b11641fe946320dda232cecb52dd9e017b6bf7de6a400a1a07562e09a70f4fcfc59ae6c75487353a1341c787983aa17968a79c0bdf075ae0ad90b350dc1648af3d10d1b71bb31eeffb93b1a6b94c083958a005c633aec19b0c2ef763a66f0a6cfbfa7c8f7d01a3b13f4da59a'
# The releases from before the hybrid signature, v0.8.1, v0.8.2 and v0.8.3 (built from the
# maintenance branches of 0.8), by the SHA-256 of their assets: without a hybrid manifest only these
# files install. Each asset maps to the list of digests allowed for it.
$PreHybridSha256 = @{
  'ct-agent-windows-aarch64.exe' = @('4d7a21daccdc1537f554e7f40ec0d295d2428212d6a11ae4df1bc87e99d72010')
  'ct-agent-windows-i686.exe' = @('88387b8efbb0fd92a51b2165f192c4cdf1e765845c5d8be793a016925aa8a291')
  'ct-agent-windows-x86_64.exe' = @('fa0cd5101f23a2af2b673f1128ac4720e465210dbb6456ab7ee238de78e3bc71')
}
# v0.8.2, by the SHA-256 of its assets (release build of tag v0.8.2).
$PreHybridSha256V082 = @{
  'ct-agent-windows-aarch64.exe' = '47e4956cea2ce5cabea3cb71f54a76fbfc7b7b96ee07b49421f055bb34c05d41'
  'ct-agent-windows-i686.exe' = '07758c7ba50c8911619cffff997b992a4e8b335a9d9e27bb7667461d8deb1ea3'
  'ct-agent-windows-x86_64.exe' = '33a3b9ae0de9af47c0dc0db9d8674109634e219d2d434166abc279c5928ae208'
}
foreach ($k in $PreHybridSha256V082.Keys) { $PreHybridSha256[$k] = @($PreHybridSha256[$k]) + $PreHybridSha256V082[$k] }
# v0.8.3, by the SHA-256 of its assets (release build of tag v0.8.3).
$PreHybridSha256V083 = @{
  'ct-agent-windows-aarch64.exe' = 'be8fe42ec94f7948e2cc5181872345f0660c047f3a611e6a75a9104007179e6b'
  'ct-agent-windows-i686.exe' = 'e6ee89a51b087617aba2cccdaaf7aad983df5227c5d2d6c57680d6fbe94f65e3'
  'ct-agent-windows-x86_64.exe' = 'f5c293f0c05a6dc957f51d9242b31fc4860d155a3271532c00520702cb7a2d08'
}
foreach ($k in $PreHybridSha256V083.Keys) { $PreHybridSha256[$k] = @($PreHybridSha256[$k]) + $PreHybridSha256V083[$k] }
# Whether this download is one of the pinned files of that very asset.
function Test-PreHybridDigest([string]$asset, [string]$digest) {
  if (-not $digest -or -not $PreHybridSha256.ContainsKey($asset)) { return $false }
  return @($PreHybridSha256[$asset]) -contains $digest.ToLowerInvariant()
}
# The versions that are pinned above (0.8.1, 0.8.2, 0.8.3) and no others.
function Test-PreHybridVersion([string]$version) { return $version -ceq '0.8.1' -or $version -ceq '0.8.2' -or $version -ceq '0.8.3' }
$ReleaseVerifier = @'
# >>> ct-release-verify.py
#!/usr/bin/env python3
# ct-release-verify: verify the hybrid signature (Ed25519 AND ML-DSA-65) of a ct-agent
# release manifest. Standard library only, verification only (no secret is ever handled).
#
#   ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]
#
# MANIFEST is release-manifest.hybrid, SIGNATURE release-manifest.hybrid.sig (hex of
# alg(1) | Ed25519(64) | ML-DSA-65(3309)), each PUBKEY_HEX a pinned release key (hex of
# alg(1) | Ed25519(32) | ML-DSA-65(1952)). Exit 0 if both halves verify under one of the
# keys, 1 if not, 2 on a usage or format error.
#
# This is the installer's own check: it does not run the binary it is about to install.
# The same statement is verified by ct-agent (native/src/wrap/release.rs, libcrux) from
# then on; scripts/tests/test-release-verify.sh holds the two against each other.
# ML-DSA-65 as in FIPS 204 (ML-DSA.Verify with a context string), Ed25519 as in RFC 8032.
import hashlib
import sys

FRAME_DOMAIN = b"ct-hybrid-sig-v1"
FINGERPRINT_DOMAIN = b"ct-hybrid-pk-v1"
RELEASE_DOMAIN = b"ct-agent-release-manifest-v1"
ALG_HYBRID = 1

# ---------------------------------------------------------------------- ML-DSA-65 (FIPS 204)
Q = 8380417
D = 13
K, L = 6, 5
TAU = 49
CTILDE = 48
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = 196
OMEGA = 55
PK_LEN = 32 + K * 320
SIG_LEN = CTILDE + L * 640 + OMEGA + K


def _brv8(x):
    return int("{:08b}".format(x)[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(256)]


def _ntt(a):
    a = list(a)
    k, ln = 0, 128
    while ln >= 1:
        for start in range(0, 256, 2 * ln):
            k += 1
            z = ZETAS[k]
            for j in range(start, start + ln):
                t = z * a[j + ln] % Q
                a[j + ln] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        ln //= 2
    return a


def _intt(a):
    a = list(a)
    k, ln = 256, 1
    while ln < 256:
        for start in range(0, 256, 2 * ln):
            k -= 1
            z = -ZETAS[k]
            for j in range(start, start + ln):
                t = a[j]
                a[j] = (t + a[j + ln]) % Q
                a[j + ln] = z * (t - a[j + ln]) % Q
        ln *= 2
    return [x * 8347681 % Q for x in a]


def _bits(data, width, count):
    value = int.from_bytes(data, "little")
    mask = (1 << width) - 1
    return [(value >> (width * i)) & mask for i in range(count)]


def _rej_ntt_poly(seed):
    out, n = [], 1024
    while True:
        stream = hashlib.shake_128(seed).digest(n)
        out = []
        for i in range(0, n - 2, 3):
            c = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if c < Q:
                out.append(c)
                if len(out) == 256:
                    return out
        n *= 2


def _sample_in_ball(ctilde):
    n = 512
    while True:
        stream = hashlib.shake_256(ctilde).digest(n)
        signs = int.from_bytes(stream[:8], "little")
        c, pos, short = [0] * 256, 8, False
        for i in range(256 - TAU, 256):
            while True:
                if pos >= n:
                    short = True
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if short:
                break
            c[i] = c[j]
            c[j] = Q - 1 if signs & 1 else 1
            signs >>= 1
        if not short:
            return c
        n *= 2


def _use_hint(h, r):
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA2)
    if h:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def mldsa65_verify(pk, message, context, sig):
    if len(pk) != PK_LEN or len(sig) != SIG_LEN or len(context) > 255:
        return False
    rho = pk[:32]
    t1 = [_bits(pk[32 + 320 * i:32 + 320 * (i + 1)], 10, 256) for i in range(K)]
    ctilde = sig[:CTILDE]
    z = []
    for i in range(L):
        packed = sig[CTILDE + 640 * i:CTILDE + 640 * (i + 1)]
        z.append([GAMMA1 - v for v in _bits(packed, 20, 256)])
    if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False
    y = sig[CTILDE + 640 * L:]
    hints, index = [[0] * 256 for _ in range(K)], 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return False
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return False
            hints[i][y[index]] = 1
            index += 1
    if any(y[i] for i in range(index, OMEGA)):
        return False

    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes([0, len(context)]) + context + message).digest(64)
    c_hat = _ntt(_sample_in_ball(ctilde))
    z_hat = [_ntt([c % Q for c in poly]) for poly in z]
    w1 = bytearray()
    for i in range(K):
        acc = [0] * 256
        for s in range(L):
            a = _rej_ntt_poly(rho + bytes([s, i]))
            zs = z_hat[s]
            for n in range(256):
                acc[n] += a[n] * zs[n]
        t_hat = _ntt([(c << D) % Q for c in t1[i]])
        w = _intt([(acc[n] - c_hat[n] * t_hat[n]) % Q for n in range(256)])
        packed = 0
        for n in range(256):
            packed |= _use_hint(hints[i][n], w[n]) << (4 * n)
        w1 += packed.to_bytes(128, "little")
    return hashlib.shake_256(mu + bytes(w1)).digest(CTILDE) == ctilde


# ------------------------------------------------------------------------ Ed25519 (RFC 8032)
P = 2 ** 255 - 19
ORDER = 2 ** 252 + 27742317777372353535851937790883648493
D_ED = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _pt_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D_ED % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _pt_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _pt_add(q, p)
        p = _pt_add(p, p)
        s >>= 1
    return q


def _pt_eq(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _pt_decode(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D_ED * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
BASE = _pt_decode(_GY.to_bytes(32, "little"))


def ed25519_verify(pk, message, sig):
    if len(pk) != 32 or len(sig) != 64:
        return False
    a, r = _pt_decode(pk), _pt_decode(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= ORDER:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + message).digest(), "little") % ORDER
    return _pt_eq(_pt_mul(s, BASE), _pt_add(r, _pt_mul(h, a)))


# ------------------------------------------------------------------- the hybrid signature
def _var(b):
    return len(b).to_bytes(4, "little") + b


def hybrid_verify(pubkey, domain, message, signature):
    """Both halves over the same framed message (ct_common::ctwrap::hybrid_sig)."""
    if len(pubkey) != 1 + 32 + PK_LEN or len(signature) != 1 + 64 + SIG_LEN:
        return False
    if pubkey[0] != ALG_HYBRID or signature[0] != ALG_HYBRID:
        return False
    fingerprint = hashlib.sha256(_var(FINGERPRINT_DOMAIN) + pubkey).digest()
    framed = _var(FRAME_DOMAIN) + bytes([pubkey[0]]) + fingerprint + _var(domain) + _var(message)
    ed = ed25519_verify(pubkey[1:33], framed, signature[1:65])
    pq = mldsa65_verify(pubkey[33:], framed, FRAME_DOMAIN, signature[65:])
    return ed and pq


def main(argv):
    if len(argv) < 4:
        sys.stderr.write("usage: ct-release-verify.py MANIFEST SIGNATURE PUBKEY_HEX [PUBKEY_HEX...]\n")
        return 2
    try:
        with open(argv[1], "rb") as f:
            manifest = f.read()
        with open(argv[2], "rb") as f:
            signature = bytes.fromhex(f.read().decode("ascii").strip())
        keys = [bytes.fromhex(k.strip()) for k in argv[3:]]
    except (OSError, ValueError) as e:
        sys.stderr.write("ct-release-verify: %s\n" % e)
        return 2
    if any(hybrid_verify(key, RELEASE_DOMAIN, manifest, signature) for key in keys):
        return 0
    sys.stderr.write("ct-release-verify: not signed (Ed25519 and ML-DSA-65) by a pinned release key\n")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
# <<< ct-release-verify.py
'@

# What is missing, why it is needed, where to get it.
$PythonHelpUrl = 'https://www.python.org/downloads/'
function Get-PythonMissingMessage([string]$outcome) {
  $looked = if ($env:CT_AGENT_PYTHON) { $env:CT_AGENT_PYTHON } else { 'python3, python, py -3' }
  return @(
    "Python 3 is missing (looked for: $looked)",
    '  why: this installer checks the hybrid release signature (Ed25519 and ML-DSA-65) of the',
    '       download itself, with its own verifier; without Python 3 it cannot check the hybrid release signature',
    "  how to install Python 3: $PythonHelpUrl",
    '       Windows: winget install Python.Python.3    macOS: brew install python    Debian/Ubuntu: sudo apt install python3',
    '  or name a ct-agent that is already on this machine as the checker: $env:CT_AGENT_VERIFIER = ''C:\path\to\ct-agent.exe''',
    "  $outcome"
  ) -join "`n"
}

# Whether the check of the hybrid manifest is certain to be needed, known before anything is
# downloaded: a named release (-Version) other than v0.8.1, v0.8.2 and v0.8.3 (pinned by SHA-256), with no
# installed ct-agent as the checker, not a private mirror on its classic checks, not Docker.
# Without -Version the release is whatever "latest" is when the download answers; if that
# one carries a hybrid manifest, Install-Binary says the same thing then.
function Test-ReleaseCheckerNeeded([bool]$versionGiven, [string]$version, [string]$mode) {
  if ($mode -eq 'docker') { return $false }
  if ($env:CT_AGENT_VERIFIER) { return $false }
  if (-not $versionGiven) { return $false }
  if (Test-PreHybridVersion $version) { return $false }
  if ($env:CT_AGENT_ALLOW_CLASSIC_RELEASE -in @('1', 'true', 'yes', 'on')) { return $false }
  return $true
}

# Before anything is downloaded: without a Python 3 for the verifier, stop here.
function Assert-ReleaseChecker {
  if (-not (Test-ReleaseCheckerNeeded $script:VersionGiven $script:Version $Mode)) { return }
  if (Find-Python) { return }
  Die (Get-PythonMissingMessage 'nothing was downloaded, nothing was installed')
}

# The Python 3 to run the verifier with: $env:CT_AGENT_PYTHON, python3, python, or py -3.
function Find-Python {
  $candidates = @()
  if ($env:CT_AGENT_PYTHON) { $candidates += ,@($env:CT_AGENT_PYTHON) } else { $candidates += ,@('python3'); $candidates += ,@('python'); $candidates += ,@('py', '-3') }
  foreach ($c in $candidates) {
    $exe = $c[0]
    $rest = @($c | Select-Object -Skip 1)
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    try {
      & $exe @rest -I -c 'import hashlib, sys; hashlib.shake_256; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>&1 | Out-Null
      if ($LASTEXITCODE -eq 0) { return ,$c }
    } catch { }
  }
  return $null
}

# The same truthy values as setup.sh: exactly 1, true, yes, on (lower case, as there).
# "0", "false", "YES" and empty are NOT set.
function Test-Truthy([string]$value) {
  return ($value -cmatch '^(1|true|yes|on)$')
}

# The Ed25519 release key, the same one setup.sh and native/src/self_update.rs pin (hex, a
# space-separated list during a rotation). Only $env:CT_AGENT_RELEASE_PUBKEY replaces it, never
# anything the release base serves.
$ReleaseEd25519Pubkeys = '73706122db4e9186743ab3aabdf55d80ecf7f08ddc6c5243c9887f7d9bcc9a78'

# An OpenSSL >= 3 that can check a raw Ed25519 signature (`pkeyutl -rawin`): on PATH, or the one
# Git for Windows bundles. $null if there is none.
function Find-OpenSsl {
  $candidates = @()
  $onPath = Get-Command openssl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($onPath) { $candidates += $onPath.Source }
  foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
    if (-not $pf) { continue }
    foreach ($rel in @('Git\usr\bin\openssl.exe', 'Git\mingw64\bin\openssl.exe', 'Programs\Git\usr\bin\openssl.exe', 'Programs\Git\mingw64\bin\openssl.exe')) {
      $c = Join-Path $pf $rel
      if (Test-Path -LiteralPath $c) { $candidates += $c }
    }
  }
  foreach ($c in $candidates) {
    try {
      $help = (& $c pkeyutl -help 2>&1 | Out-String)
      if ($help -match '-rawin') { return $c }
    } catch { }
  }
  return $null
}

# Verify the signed release-manifest.json the way setup.sh does: release-manifest.sig (base64) is an
# Ed25519 signature over the manifest bytes under a pinned key, and the manifest lists this asset
# with this digest (and, for a named release, this tag). Returns 'ok', 'unavailable' (no usable
# OpenSSL) or 'failed: <reason>'. Nothing from the release base is trusted for the key.
function Test-ReleaseManifestEd25519([string]$asset, [string]$digest) {
  $openssl = Find-OpenSsl
  if (-not $openssl) { return 'unavailable' }
  $manifest = Get-ReleaseText "$ReleaseBase/release-manifest.json"
  if (-not $manifest) { return 'failed: the release publishes no release-manifest.json' }
  $sigText = Get-ReleaseText "$ReleaseBase/release-manifest.sig"
  if (-not $sigText) { return 'failed: the release publishes no release-manifest.sig' }
  try { $sigBytes = [System.Convert]::FromBase64String($sigText.Trim()) } catch { return 'failed: release-manifest.sig is not base64' }
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-agent-setup-" + [System.Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $manifestPath = Join-Path $tmp 'manifest'
    $sigPath = Join-Path $tmp 'sig'
    [System.IO.File]::WriteAllText($manifestPath, $manifest, $utf8)
    [System.IO.File]::WriteAllBytes($sigPath, $sigBytes)
    $keys = if ($env:CT_AGENT_RELEASE_PUBKEY) { $env:CT_AGENT_RELEASE_PUBKEY } else { $ReleaseEd25519Pubkeys }
    $verified = $false
    foreach ($key in @($keys -split '\s+' | Where-Object { $_ })) {
      if ($key -notmatch '^[0-9a-fA-F]{64}$') { continue }
      # SubjectPublicKeyInfo of a raw ed25519 key: the fixed 12-byte DER prefix, then the key.
      $hex = '302a300506032b6570032100' + $key
      $der = [byte[]]::new($hex.Length / 2)
      for ($i = 0; $i -lt $der.Length; $i++) { $der[$i] = [System.Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
      $derPath = Join-Path $tmp 'pub.der'
      $pemPath = Join-Path $tmp 'pub.pem'
      [System.IO.File]::WriteAllBytes($derPath, $der)
      & $openssl pkey -pubin -inform DER -in $derPath -out $pemPath 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { continue }
      & $openssl pkeyutl -verify -pubin -inkey $pemPath -rawin -in $manifestPath -sigfile $sigPath 2>&1 | Out-Null
      if ($LASTEXITCODE -eq 0) { $verified = $true; break }
    }
    if (-not $verified) { return 'failed: release-manifest.json does not verify against the pinned release key' }
    if (-not $manifest.Contains("`"$asset`":`"$($digest.ToLowerInvariant())`"")) {
      return "failed: the signed release-manifest.json does not list $asset with this digest"
    }
    if ($script:Version -and -not $manifest.Contains("`"tag`":`"v$($script:Version)`"")) {
      return "failed: the signed release-manifest.json is not the one of release v$($script:Version)"
    }
    return 'ok'
  } finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  }
}

function Install-Binary {
  $asset = "ct-agent-windows-$($script:Arch).exe"
  $url = "$ReleaseBase/$asset"
  $named = if ($script:Version) { " of release v$($script:Version)" } else { '' }
  $download = Join-Path (Get-Location) 'ct-agent.download.exe'
  Log "downloading $asset$named"
  try {
    Invoke-WebRequest -Uri $url -OutFile $download -UseBasicParsing
  } catch {
    Remove-Item $download -ErrorAction SilentlyContinue
    Die "download failed: $url"
  }
  $sumText = Get-ReleaseText "$url.sha256"
  if (-not $sumText) {
    Remove-Item $download -ErrorAction SilentlyContinue
    Die "no $asset.sha256 at $ReleaseBase -- refusing to install an unverified binary"
  }
  $expected = (($sumText -split '\s+') | Where-Object { $_ } | Select-Object -First 1)
  $actual = (Get-FileHash $download -Algorithm SHA256).Hash
  if (-not $expected -or $expected -notmatch '^[0-9a-fA-F]{64}$' -or $actual -ne $expected.ToUpperInvariant()) {
    Remove-Item $download -ErrorAction SilentlyContinue
    Die "$asset does not match its .sha256 -- refusing to install it"
  }
  Ok "checksum verified"

  $hybrid = Get-ReleaseText "$ReleaseBase/release-manifest.hybrid"
  if ($hybrid) {
    $refuse = $null
    $sig = Get-ReleaseText "$ReleaseBase/release-manifest.hybrid.sig"
    $size = (Get-Item $download).Length
    $line = "artifact $($expected.ToLowerInvariant()) $size $asset"
    $lines = $hybrid -split "`n"
    if (-not $sig) {
      $refuse = 'the release publishes release-manifest.hybrid without its signature'
    } elseif ($lines -cnotcontains $line) {
      $refuse = "release-manifest.hybrid does not list $asset with this size and digest"
    } elseif ($script:Version -and ($lines -cnotcontains "version $($script:Version)")) {
      $refuse = "release-manifest.hybrid is not the one of release v$($script:Version)"
    } elseif ($refuse = Get-OlderThanInstalledMessage $lines) {
      # $refuse is set by the condition: a bare install does not go back (R2-2)
    } else {
      $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-agent-setup-" + [System.Guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $tmp | Out-Null
      try {
        # Written byte for byte: the signatures are over exactly what the release serves.
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $manifestPath = Join-Path $tmp 'release-manifest.hybrid'
        $sigPath = Join-Path $tmp 'release-manifest.hybrid.sig'
        [System.IO.File]::WriteAllText($manifestPath, $hybrid, $utf8)
        [System.IO.File]::WriteAllText($sigPath, $sig, $utf8)
        if ($env:CT_AGENT_VERIFIER) {
          $verifier = $env:CT_AGENT_VERIFIER
          if (-not (Test-Path $verifier) -or ((Resolve-Path $verifier).Path -eq (Resolve-Path $download).Path)) {
            $refuse = 'CT_AGENT_VERIFIER must be a ct-agent already on this machine, not the download'
          } else {
            & $verifier release-manifest verify --pinned $manifestPath 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { $refuse = 'the hybrid release signature does not verify' }
            $checkedBy = "the installed ct-agent $verifier"
          }
        } else {
          $python = Find-Python
          if (-not $python) {
            $refuse = Get-PythonMissingMessage 'the download was discarded, nothing was installed'
          } else {
            $verifyPath = Join-Path $tmp 'ct-release-verify.py'
            [System.IO.File]::WriteAllText($verifyPath, ($ReleaseVerifier -replace "`r`n", "`n"), $utf8)
            $keys = if ($env:CT_AGENT_RELEASE_HYBRID_PUBKEY) { $env:CT_AGENT_RELEASE_HYBRID_PUBKEY } else { $ReleaseHybridPubkeys }
            $keyArgs = @($keys -split '\s+' | Where-Object { $_ })
            $exe = $python[0]
            $rest = @($python | Select-Object -Skip 1)
            & $exe @rest -I $verifyPath $manifestPath $sigPath @keyArgs 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { $refuse = 'the hybrid release signature does not verify' }
            $checkedBy = "this script's own verifier"
          }
        }
      } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
      }
    }
    if ($refuse) {
      Remove-Item $download -ErrorAction SilentlyContinue
      Die "$refuse -- refusing to install $asset"
    }
    Ok "hybrid release signature verified (Ed25519 and ML-DSA-65, by $checkedBy)"
  } elseif (Test-PreHybridDigest $asset $expected) {
    Ok "release from before the hybrid signature (v0.8.1, v0.8.2 or v0.8.3): this file is the one this script pins by SHA-256"
  } elseif (Test-Truthy $env:CT_AGENT_ALLOW_CLASSIC_RELEASE) {
    # A release from before the hybrid signature has only the Ed25519 manifest, and the .sha256
    # next to the binary comes from the same place as the binary: it is not authenticity. So the
    # signed manifest is verified here (OpenSSL >= 3, as setup.sh does); with no OpenSSL the
    # install is refused unless CT_AGENT_UPDATE_SKIP_VERIFY is set (ct-agent#349).
    if (Test-Truthy $env:CT_AGENT_UPDATE_SKIP_VERIFY) {
      Warn "CT_AGENT_UPDATE_SKIP_VERIFY is set: Ed25519 release signature NOT verified; this release has no hybrid manifest: installed on its checksum alone"
    } else {
      $ed = Test-ReleaseManifestEd25519 $asset $expected
      if ($ed -eq 'ok') {
        Ok "release signature verified (Ed25519; this release has no hybrid manifest)"
      } elseif ($ed -eq 'unavailable') {
        Remove-Item $download -ErrorAction SilentlyContinue
        Die "this release has no hybrid manifest and its Ed25519 signature cannot be verified here: no OpenSSL >= 3 found (PATH, or the one of Git for Windows) -- refusing to install $asset. Install Git for Windows or OpenSSL 3, or set CT_AGENT_UPDATE_SKIP_VERIFY=1 to accept the checksum alone"
      } else {
        Remove-Item $download -ErrorAction SilentlyContinue
        Die "$($ed -replace '^failed: ', '') -- refusing to install $asset"
      }
    }
  } else {
    Remove-Item $download -ErrorAction SilentlyContinue
    Die "the release publishes no release-manifest.hybrid (Ed25519 and ML-DSA-65 signature) -- refusing to install $asset. Without it only v0.8.1, v0.8.2 and v0.8.3 install (pinned by SHA-256); a private mirror of an older build needs CT_AGENT_ALLOW_CLASSIC_RELEASE=1"
  }
  Move-Item -Force $download .\ct-agent.exe
  Ok "ct-agent binary ready$(if ($script:Version) { " (release v$($script:Version))" })"
}

# The CLI subcommands (expose, wrap, ssh, login, channel ...) take everything via flags and
# need no .env, tunnel config or running agent.
function Install-ClientOnly {
  Test-Environment
  Install-Binary
  Write-Host ''
  Log "done -- ct-agent CLI installed at $(Join-Path (Get-Location) 'ct-agent.exe') (no serving agent was started)"
  Write-Host '  then see:  .\ct-agent.exe --help'
}

function Install-Direct {
  # ct-agent#341: a re-run that doesn't stop an already-running agent tries to
  # Move-Item over its still-open ct-agent.exe later in this function, which
  # fails with a raw file-in-use error instead of a clear message -- or, on
  # platforms where the move happens to succeed, starts a second process
  # under the same identity.
  if (Test-Path $PidFile) {
    $oldPid = Get-Content $PidFile -ErrorAction SilentlyContinue
    $oldProc = if ($oldPid) { Get-Process -Id $oldPid -ErrorAction SilentlyContinue } else { $null }
    if ($oldProc) {
      Log "stopping the previous ct-agent (pid $oldPid) before starting a new one"
      Stop-Process -Id $oldPid -ErrorAction SilentlyContinue
      Start-Sleep -Seconds 1
      if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {
        Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
      }
    }
    Remove-Item $PidFile -ErrorAction SilentlyContinue
  }

  Install-Binary

  $fresh = -not ((Test-Path $StateDir) -and (Get-ChildItem $StateDir -ErrorAction SilentlyContinue))
  if (-not $fresh) { Ok "existing state in $StateDir -- restoring bound identity" }

  # `ct-agent.exe onboard` (and the bare invocation with CT_AGENT_JOIN_TOKEN set --
  # they're the same code path) never returns: once onboarding succeeds it falls
  # straight into serving, forever. Running it synchronously before starting a
  # separate background process would just hang on a genuinely fresh install
  # (found live testing setup.sh's Linux twin). Fix: always background it up
  # front, then on a fresh install confirm onboarding completed by watching for
  # its persisted state file rather than waiting on the process to exit.
  Log "starting ct-agent in the background"
  $proc = Start-Process -FilePath .\ct-agent.exe -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput .\ct-agent.log -RedirectStandardError .\ct-agent.err.log
  Set-Content -Path $PidFile -Value $proc.Id

  Start-Sleep -Seconds 1
  if ($proc.HasExited) { Die "ct-agent exited immediately -- see .\ct-agent.log for details" }

  if ($fresh) {
    Log "onboarding (reads CT_AGENT_JOIN_TOKEN/CT_AGENT_TOKEN from the environment, never the command line)"
    $tenantFile = Join-Path $StateDir 'tenant'
    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline -and -not (Test-Path $tenantFile)) {
      if ($proc.HasExited) { Die "onboarding failed -- see .\ct-agent.log for details" }
      Start-Sleep -Seconds 1
    }
    if (-not (Test-Path $tenantFile)) {
      Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue
      Remove-Item $PidFile -ErrorAction SilentlyContinue
      Die "onboarding did not complete within 45s -- see .\ct-agent.log for details"
    }
    Ok "onboarded"
  }

  Ok "running, pid $($proc.Id) (logs: .\ct-agent.log)"
}

function Install-Docker {
  # Pinned to the latest RELEASE tag, not the moving `#main` branch tip -- parity
  # with setup.sh: two installs a day apart must not build different, unaudited
  # commits.
  Log "resolving the latest ct-agent release tag"
  $latestTag = $null
  try { $latestTag = (Invoke-RestMethod -Uri 'https://api.github.com/repos/scimbe/ct-agent/releases/latest').tag_name } catch { }
  if (-not $latestTag) { Die "could not resolve the latest ct-agent release tag from GitHub" }
  Log "building the Docker image (pinned to release $latestTag)"
  # Build straight from this repo's git history (docker supports git-URL build
  # contexts natively) -- this script is commonly run with no local checkout.
  # buildx (not the classic builder) is required here: the Dockerfile's
  # TARGETOS/TARGETARCH build args are only auto-populated by buildx, and a
  # plain `docker build` leaves them empty, failing with "unsupported
  # TARGETARCH: " on every platform (#3).
  docker buildx build --load -t ct-agent:local --build-arg "CT_AGENT_RELEASE=$latestTag" "https://github.com/scimbe/ct-agent.git#${latestTag}:docker"
  if ($LASTEXITCODE -ne 0) { Die "docker build failed" }
  Log "starting the container"
  # ct-agent#350: under $ErrorActionPreference = 'Stop' (set at the top of this script),
  # redirecting a NATIVE command's stderr with `2>` makes PowerShell 5.1 (and early 7.x)
  # wrap its first stderr line as a terminating ErrorRecord -- `docker rm` on a
  # not-yet-existing container (the normal first-install case) writes exactly that line.
  # Scoped to just this call so every other native command keeps failing loudly.
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = 'SilentlyContinue'
  docker rm -f ct-agent 2>$null | Out-Null
  $ErrorActionPreference = $prevEap
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  $absState = (Resolve-Path $StateDir).Path
  # Import-DotEnv resolved the redeemed tokens, CT_AGENT_ID, CT_AGENT_EDGE and the
  # other defaults into THIS process's environment; a bare --env-file .env drops
  # all of them (and fails outright when there is no .env). `-e NAME` without a
  # value makes docker copy it from our environment, keeping secrets out of argv.
  $envFile = @()
  if (Test-Path .env) { $envFile = @('--env-file', '.env') }
  $hostStateDir = $env:CT_AGENT_STATE_DIR
  $hostCapOut = $env:CT_AGENT_CAPABILITY_OUT
  $env:CT_AGENT_STATE_DIR = '/state'
  $env:CT_AGENT_CAPABILITY_OUT = '/state/capability.bin'
  try {
    docker run -d --name ct-agent @envFile -v "${absState}:/state" `
      -e CT_AGENT_CP_URL -e CT_AGENT_HOSTNAME -e CT_AGENT_ORIGIN -e CT_AGENT_ORIGIN_PROTO `
      -e CT_AGENT_JOIN_TOKEN -e CT_AGENT_TOKEN -e CT_AGENT_MODE -e CT_AGENT_EDGE_CERT_URL `
      -e CT_AGENT_ID -e CT_AGENT_EDGE -e CT_AGENT_STATE_DIR -e CT_AGENT_CAPABILITY_OUT `
      ct-agent:local
    $runExit = $LASTEXITCODE
  } finally {
    $env:CT_AGENT_STATE_DIR = $hostStateDir
    $env:CT_AGENT_CAPABILITY_OUT = $hostCapOut
  }
  if ($runExit -ne 0) { Die "docker run failed" }
  if ($env:CT_AGENT_ORIGIN -match '^(127\.|localhost|\[::1\])') {
    Warn "CT_AGENT_ORIGIN=$($env:CT_AGENT_ORIGIN) is loopback: inside the container that is the"
    Warn "container itself, not this host. Point it at an address the container can reach."
  }
  Ok "container 'ct-agent' running (logs: docker logs -f ct-agent)"
}

# --- 6. bring up to Gelb (default) or Grün ---------------------------------------
# One admission poll. The routing token goes in the x-ct-agent-token header, like the agent's own
# poll (acme_orchestrate.rs): a token in a URL path ends up in proxy and access logs. The old
# token-in-path route is used ONLY when the control plane answers 404 on the new one (a control
# plane from before the header route, ct-agent#98/#171); any other failure is a failed poll.
$script:AdmissionLegacyNoted = $false
function Get-AdmissionStatus {
  $base = $env:CT_AGENT_CP_URL.TrimEnd('/')
  try {
    return Invoke-RestMethod -Uri "$base/agent/acme-admission/$($env:CT_AGENT_HOSTNAME)" -Headers @{ 'x-ct-agent-token' = $env:CT_AGENT_TOKEN } -MaximumRedirection 0
  } catch {
    $code = $null
    if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
    if ($code -ne 404) { throw }
  }
  if (-not $script:AdmissionLegacyNoted) {
    $script:AdmissionLegacyNoted = $true
    Warn "this control plane has no header route for the admission status; falling back to the old token-in-URL route (upgrade the control plane)"
  }
  return Invoke-RestMethod -Uri "$base/agent/acme-admission/$($env:CT_AGENT_TOKEN)/$($env:CT_AGENT_HOSTNAME)"
}

$script:FinalStatus = 'unknown'
function Wait-ForTier {
  Log "checking certificate tier (Rot -> Gelb -> Grün)"
  $deadline = (Get-Date).AddSeconds(120)
  $status = ''
  $last = ''
  while ((Get-Date) -lt $deadline) {
    try {
      $resp = Get-AdmissionStatus
      $status = $resp.status
    } catch { $status = '' }
    if ($status -and $status -ne $last) {
      switch ($status) {
        'rot'   { Warn "Rot -- still being set up, waiting..." }
        'gelb'  { Ok "Gelb -- live now via the shared certificate" }
        'gruen' { Ok "Grün -- your own certificate, fully zero-knowledge" }
      }
      $last = $status
    }
    if ($status -eq 'gruen') { break }
    if ($status -eq 'gelb' -and -not $Green) { break }
    Start-Sleep -Seconds 3
  }

  if ($status -eq 'gelb' -and $Green) {
    Warn "Gelb->Grün: your origin ($($env:CT_AGENT_ORIGIN)) must serve PLAIN HTTP right now,"
    Warn "not TLS -- it only needs its own certificate once Grün is reached."
    if ($Mode -eq 'docker') {
      # Same bug as scripts/setup.sh had before its fix: there is no
      # .\ct-agent.exe on the host in -Docker mode -- Install-Docker only
      # builds and runs a container, it never places a binary here -- so
      # Start-Process below would fail outright. Mirroring the bash fix
      # rather than guessing at an untested docker-exec/docker-cp flow.
      Warn "-Green isn't automated in -Docker mode yet -- run this yourself once you're ready:"
      Warn "  docker exec ct-agent sh -c 'CT_ACME_CERT_OUT_DIR=/ct-agent-cert ct-agent certificate' &"
      Warn "  # then, once it reports Grün above: docker cp ct-agent:/ct-agent-cert .\ct-agent-cert"
    } else {
      Log "requesting your own certificate (ct-agent certificate)"
      $env:CT_ACME_CERT_OUT_DIR = if ($env:CT_ACME_CERT_OUT_DIR) { $env:CT_ACME_CERT_OUT_DIR } else { '.\ct-agent-cert' }
      # ct-agent#366: own log files -- .\ct-agent.log/.err.log are still open by the
      # serving agent Install-Direct started, and Start-Process redirection CREATES the
      # target file rather than appending, so reusing those paths either hits a sharing
      # violation or truncates the serving agent's log out from under it.
      Start-Process -FilePath .\ct-agent.exe -ArgumentList 'certificate' -WindowStyle Hidden `
        -RedirectStandardOutput .\ct-agent-cert.log -RedirectStandardError .\ct-agent-cert.err.log
      Ok "certificate issuance running in the background (watch .\ct-agent-cert.log)"
    }
  }
  $script:FinalStatus = if ($status) { $status } else { 'unknown' }
}

# --- 7. final report ---------------------------------------------------------------
function Show-FinalReport {
  Write-Host ""
  Log "done -- current tier: $($script:FinalStatus)"
  if ($Mode -eq 'docker') {
    Write-Host "  stop:   docker stop ct-agent"
    Write-Host "  reset:  docker rm -f ct-agent; Remove-Item -Recurse -Force '$StateDir'; ./scripts/setup.ps1 -Docker"
  } else {
    Write-Host "  stop:   Stop-Process -Id (Get-Content '$PidFile') -ErrorAction SilentlyContinue"
    Write-Host "  reset:  Stop-Process -Id (Get-Content '$PidFile') -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force '$StateDir','$PidFile' -ErrorAction SilentlyContinue; ./scripts/setup.ps1"
    Write-Host "  rotate origin key only (keep the same tunnel): .\ct-agent.exe rotate"
  }
  Write-Host "  full revoke/delete of the tunnel itself: use the portal UI ($($env:CT_AGENT_CP_URL.TrimEnd('/'))/portal/tunnels) -- not scriptable today."
  if ($script:FinalStatus -eq 'gelb') {
    Write-Host ""
    Write-Host "  Still Gelb. To get your own certificate (Grün) once you're ready:"
    Write-Host "    1. Make sure $($env:CT_AGENT_ORIGIN) serves PLAIN HTTP (not TLS) for now."
    # ct-agent#348: CT_AGENT_TOKEN is a bearer credential -- it stays out of this
    # printed hint (terminal scrollback, any captured install log); the
    # operator's own .env (or shell environment, for the one-liner) has it.
    Write-Host "    2. `$env:CT_AGENT_CP_URL='$($env:CT_AGENT_CP_URL)'; `$env:CT_AGENT_TOKEN='<see .env, or your shell env if you used the one-liner>'; `$env:CT_AGENT_HOSTNAME='$($env:CT_AGENT_HOSTNAME)'; .\ct-agent.exe certificate"
    Write-Host "    3. Once Grün, switch $($env:CT_AGENT_ORIGIN) back to serving its own TLS cert."
  }
}

function Invoke-Main {
  Initialize-Release
  Assert-ReleaseChecker
  if ($ClientOnly) { Install-ClientOnly; return }
  Test-Environment
  Confirm-Mode
  Import-DotEnv
  Install-Template
  if ($Mode -eq 'docker') { Install-Docker } else { Install-Direct }
  Wait-ForTier
  Show-FinalReport
}
# Guarded so scripts/tests/*.ps1 can dot-source this file to unit-test
# individual functions (e.g. Import-DotEnv) without it immediately
# downloading/running a real agent -- Invoke-Main only fires on a direct
# invocation, mirroring setup.sh's identical BASH_SOURCE guard.
if ($MyInvocation.InvocationName -ne '.') {
  Invoke-Main
}
