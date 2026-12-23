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

.NOTES
  Env override: $env:CT_RELEASE_BASE (default: this repo's GitHub releases).
#>
[CmdletBinding()]
param(
  [switch]$Docker,
  [switch]$Yes,
  [switch]$Template,
  [switch]$Green
)

$ErrorActionPreference = 'Stop'

$ReleaseBase = if ($env:CT_RELEASE_BASE) { $env:CT_RELEASE_BASE } else { 'https://github.com/scimbe/ct-agent/releases/latest/download' }
$Mode = if ($Docker) { 'docker' } else { 'direct' }
$StateDir = if ($env:CT_AGENT_STATE_DIR) { $env:CT_AGENT_STATE_DIR } else { Join-Path (Get-Location) '.ct-agent-state' }
$PidFile = Join-Path (Get-Location) 'ct-agent.pid'

function Log($msg)  { Write-Host "==> $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!] $msg" -ForegroundColor Yellow }
function Die($msg)  { Write-Host "error: $msg" -ForegroundColor Red; exit 1 }

# --- 1. environment check ------------------------------------------------------
function Test-Environment {
  Log "checking your environment"
  $script:Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64'   { 'x86_64' }
    'ARM64'   { 'aarch64' }
    'x86'     { 'i686' }
    default   { Die "unsupported architecture '$($env:PROCESSOR_ARCHITECTURE)'" }
  }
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

  $asset = "ct-agent-windows-$($script:Arch).exe"
  $url = "$ReleaseBase/$asset"
  Log "downloading $asset"
  Invoke-WebRequest -Uri $url -OutFile .\ct-agent.exe.download -UseBasicParsing
  # The binary must hash to its published .sha256 before it replaces anything. (The signed
  # release manifest is verified by scripts/setup.sh and `ct-agent update`; Windows PowerShell
  # has no built-in ed25519, so this path checks the checksum only.)
  try {
    $sumText = (Invoke-WebRequest -Uri "$url.sha256" -UseBasicParsing).Content
    if ($sumText -is [byte[]]) { $sumText = [System.Text.Encoding]::ASCII.GetString($sumText) }
  } catch {
    Remove-Item .\ct-agent.exe.download -ErrorAction SilentlyContinue
    Die "no $asset.sha256 at $ReleaseBase -- refusing to install an unverified binary"
  }
  $expected = (($sumText -split '\s+') | Where-Object { $_ } | Select-Object -First 1)
  $actual = (Get-FileHash .\ct-agent.exe.download -Algorithm SHA256).Hash
  if (-not $expected -or $expected -notmatch '^[0-9a-fA-F]{64}$' -or $actual -ne $expected.ToUpperInvariant()) {
    Remove-Item .\ct-agent.exe.download -ErrorAction SilentlyContinue
    Die "$asset does not match its .sha256 -- refusing to install it"
  }
  Move-Item -Force .\ct-agent.exe.download .\ct-agent.exe
  Ok "checksum verified"
  Warn "release signature not verified on Windows (checksum only)"
  Ok "ct-agent binary ready"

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
