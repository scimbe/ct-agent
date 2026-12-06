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
# digits and dots). Throws on anything else.
function Resolve-ReleaseBase([string]$version, [string]$root) {
  $v = $version.Trim()
  if ($v.StartsWith('v')) { $v = $v.Substring(1) }
  if ($v -cnotmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}(-[0-9A-Za-z]{1,32}(\.[0-9A-Za-z]{1,32})*)?$') {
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
  New-Item -ItemType Directory -Force -Path template | Out-Null
  $zip = Join-Path 'template' 'hello-world-pipeline.zip'
  try {
    Invoke-WebRequest -Uri "$($env:CT_AGENT_CP_URL.TrimEnd('/'))/downloads/hello-world-pipeline.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath template -Force
    Remove-Item $zip
    Ok "template unpacked into ./template"
  } catch {
    Warn "template download failed -- skipping"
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

# Download the release asset of this machine, check it, and put it in place as .\ct-agent.exe.
#  1. It must hash to its published <asset>.sha256 (always).
#  2. A release with a hybrid manifest (release-manifest.hybrid: every asset's size and digest
#     under an Ed25519 AND an ML-DSA-65 signature) must list this download with exactly its
#     size and digest, and the two signatures must verify. They are checked by the downloaded
#     binary against the release key it pins (`release-manifest verify --pinned`): Windows
#     PowerShell has neither Ed25519 nor ML-DSA-65. That adds that the hybrid statement is
#     present, consistent and about this very file; the check that needs no trust in the
#     download is the one `ct-agent update` makes from then on.
function Install-Binary {
  $asset = "ct-agent-windows-$($script:Arch).exe"
  $url = "$ReleaseBase/$asset"
  $named = if ($script:Version) { " of release v$($script:Version)" } else { '' }
  # Ends in .exe so the hybrid check below can start it.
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
    } else {
      $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-agent-setup-" + [System.Guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $tmp | Out-Null
      try {
        # Written byte for byte: the signatures are over exactly what the release serves.
        [System.IO.File]::WriteAllText((Join-Path $tmp 'release-manifest.hybrid'), $hybrid, (New-Object System.Text.UTF8Encoding($false)))
        [System.IO.File]::WriteAllText((Join-Path $tmp 'release-manifest.hybrid.sig'), $sig, (New-Object System.Text.UTF8Encoding($false)))
        & $download release-manifest verify --pinned (Join-Path $tmp 'release-manifest.hybrid') 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { $refuse = 'the hybrid release signature does not verify' }
      } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
      }
    }
    if ($refuse) {
      Remove-Item $download -ErrorAction SilentlyContinue
      Die "$refuse -- refusing to install $asset"
    }
    Ok "hybrid release signature verified (Ed25519 and ML-DSA-65, by the release key the binary pins)"
  } else {
    Warn "release signature not verified on Windows (checksum only)"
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
$script:FinalStatus = 'unknown'
function Wait-ForTier {
  Log "checking certificate tier (Rot -> Gelb -> Grün)"
  $deadline = (Get-Date).AddSeconds(120)
  $status = ''
  $last = ''
  while ((Get-Date) -lt $deadline) {
    try {
      $resp = Invoke-RestMethod -Uri "$($env:CT_AGENT_CP_URL.TrimEnd('/'))/agent/acme-admission/$($env:CT_AGENT_TOKEN)/$($env:CT_AGENT_HOSTNAME)"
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
