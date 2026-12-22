#Requires -Version 5
<#
.SYNOPSIS
  ct-agent quickstart for Windows -- the four paths of docs/quickstarts.md as one guided,
  repeatable script. It is the PowerShell counterpart of scripts/quickstart.sh (same paths,
  same questions, same variables, same rules). It asks only what it cannot work out itself,
  offers a default for everything else (Enter accepts it) and runs without questions under
  -Yes or with the matching variables set. Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  .\scripts\quickstart.ps1 tunnel       [-Yes] [-Docker]               # 1. a service under a public hostname
  .\scripts\quickstart.ps1 channel      [-Yes]                         # 2. two members, one machine, end to end
  .\scripts\quickstart.ps1 channel      -Role operator|member [-Side accept|initiate]   # several machines
  .\scripts\quickstart.ps1 ssh-tunnel   [-Yes] [-Role host|client]     # 3. ssh to a machine behind NAT, via a tunnel
  .\scripts\quickstart.ps1 ssh-channel  [-Yes] [-Role operator|member] # 4. ssh via a channel (TCP forward)
  .\scripts\quickstart.ps1 -Clean                                      # remove this script's own working directory
  .\scripts\quickstart.ps1 -Help                                       # all questions, variables and switches

.NOTES
  This script never puts a secret on a command line it builds itself: tokens come from the
  environment or a hidden prompt, and are sent in a request header from this process, not
  through a child. Files that hold secrets are restricted to the current user (icacls on
  Windows, chmod 600 elsewhere). It cannot vouch for other programs it starts (setup.ps1,
  ct-agent). Known: the agent writes the ssh owner key to ct-agent.log on its first
  terminate-mode start, so treat that file as secret. Run it again after a failure: keys, the
  registration, the member entries and the grants that already exist are reused. It overwrites
  only files it created itself. With -Yes it accepts defaults only: overwriting a different ssh
  owner key, appending to ~\.ssh\config and turning on the TCP forward each need their own
  switch (see -Help).

  The CLI is installed by scripts/setup.ps1 (-ClientOnly), which verifies the download; this
  script does not repeat that. Set CT_QS_SETUP_PS1 to use another copy of setup.ps1.
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command,
  [switch]$Yes,
  [switch]$Docker,
  [switch]$NoDemoOrigin,
  [switch]$Rekey,
  [switch]$EnableForward,
  [switch]$AllowSshKeyOverwrite,
  [switch]$AppendSshConfig,
  [switch]$Clean,
  [switch]$Help,
  [string]$Role,
  [string]$Side,
  [string]$Workdir,
  [string]$Inbox
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

$script:DefaultCp = 'https://bunsenbrenner.org'
$script:DefaultIssuer = 'https://auth.bunsenbrenner.org/realms/ct-demo'
$script:IsWin = ($env:OS -eq 'Windows_NT')
$script:Stage = 'start'
$script:Hint = 're-run with -Help'
$script:DoneMsg = ''
$script:Fg = @()
$script:ExitCode = 0
$script:Cta = ''
$script:Work = ''
$script:Cp = ''
$script:Forward = $false

# --- output ----------------------------------------------------------------------
function Log([string]$msg)  { Write-Host "==> $msg" -ForegroundColor Cyan }
function Ok([string]$msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Warn([string]$msg) { Write-Host "  [!] $msg" -ForegroundColor Yellow }
function Die([string]$msg)  { throw $msg }
function Set-Stage([string]$name, [string]$hint = 're-run the same command; finished steps are skipped') {
  $script:Stage = $name
  $script:Hint = $hint
  Log $name
}

function Show-Usage {
  @'
ct-agent quickstart for Windows -- the four paths of docs/quickstarts.md as one guided script.

  quickstart.ps1 tunnel       [-Yes] [-Docker]                     1. a service under a public hostname
  quickstart.ps1 channel      [-Yes]                               2. two members, one machine, end to end
  quickstart.ps1 channel      -Role operator|member [-Side accept|initiate]    several machines
  quickstart.ps1 ssh-tunnel   [-Yes] [-Role host|client]           3. ssh to a machine behind NAT, via a tunnel
  quickstart.ps1 ssh-channel  [-Yes] [-Role operator|member]       4. ssh via a channel (TCP forward)
  quickstart.ps1 -Clean                                            remove this script's own working directory

Every question has an environment variable of the same name; a variable that is set is never asked.

  CT_AGENT_CP_URL          control plane                         (default https://bunsenbrenner.org)
  CT_OIDC_ISSUER           login realm, asked only when a login is needed
                           (default https://auth.bunsenbrenner.org/realms/ct-demo)
  CT_QS_GRANT_HOURS        grant lifetime in hours               (default 24)
  CT_QS_WORKDIR            working directory                     (default .\ct-quickstart)
  CT_QS_SIDE               accept | initiate (several machines: which member this is)
  CT_QS_MESSAGE            test line sent from the initiating side
  CT_QS_SSH_USER           login name on the ssh target          (default: current user)
  CT_QS_FORWARD_TARGET     ssh-channel: what the accepting side allows   (default 127.0.0.1:22)
  CT_QS_LOCAL_PORT         ssh-channel: loopback port on the initiating side (default 2222)
  CT_BOOTSTRAP             tunnel: the token of the Install page (hidden prompt if unset)
  CT_AGENT_HOSTNAME        tunnel: the hostname of the Install page
  CT_AGENT_ORIGIN          tunnel: what to publish               (default 127.0.0.1:8080)
  CT_QS_OWNER_KEY_FILE     ssh-tunnel client: file holding the owner key printed by the host
  CT_QS_SETUP_PS1          path of a setup.ps1 to use instead of the one next to this script

Switches that -Yes does NOT imply (each is a separate, explicit decision):
  -EnableForward           ssh-channel: turn on the opt-in TCP forward
  -AllowSshKeyOverwrite    ssh-tunnel client: replace a different ~\.ssh\ct-agent-<host>.owner
  -AppendSshConfig         ssh-tunnel client: append the stanza to ~\.ssh\config
                           (without it, -Yes prints the stanza for you to add)

Options: -Yes (no questions), -Workdir DIR, -Inbox FILE (read pasted blocks from a file),
-Docker (tunnel only), -NoDemoOrigin, -Rekey (channel register --rekey). Tuning for slow links:
CT_QS_WAIT (seconds to wait for the test line, default 90), CT_QS_RETRIES (join retries on a
refusal, default 6).

On Windows the agent looks for the stored login only under HOME, CT_AGENT_STATE_DIR or
CT_AGENT_LOGIN_TOKEN_FILE. When none of them is set, this script points
CT_AGENT_LOGIN_TOKEN_FILE at %USERPROFILE%\.ct-agent\oidc-token.json for the programs it starts.
'@ | Write-Host
}

# --- small helpers -----------------------------------------------------------------
function Get-Now { return [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Get-EnvInt([string]$Name, [int]$Default) {
  $v = [Environment]::GetEnvironmentVariable($Name)
  if ($v -and $v -match '^[0-9]+$') { return [int]$v }
  return $Default
}
function Get-Sha8([string]$s) { if ($s.Length -ge 8) { return $s.Substring(0, 8) } else { return $s } }
function Test-Hex([string]$s) { return [bool]($s -and $s -cmatch '^[0-9a-f]+$') }
function Get-HostOf([string]$url) { return ($url -replace '^[A-Za-z]+://', '') -replace '[:/].*$', '' }
function Get-ExePath { return (Get-Process -Id $PID).Path }
function Write-Utf8([string]$Path, [string]$Text) {
  [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# Values that end up in the .env (which setup.ps1 reads without any unquoting) are checked against a
# narrow pattern first. Nothing is written that needs quoting.
$script:ReHost = '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
$script:ReUrl = '^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$'
$script:ReOrigin = '^[A-Za-z0-9.-]+:[0-9]+$'
$script:ReToken = '^[A-Za-z0-9._~+/=-]+$'
function Assert-Shape([string]$Label, [string]$Value, [string]$Re) {
  if ($Value -cnotmatch $Re) { Die "$Label holds characters it should not (allowed pattern: $Re) -- nothing was written" }
}
function Test-LocalHttp([string]$u) { return [bool]($u -match '^http://(127\.0\.0\.1|localhost|\[::1\])([:/]|$)') }
function Assert-CpUrl([string]$u) {
  Assert-Shape 'CT_AGENT_CP_URL' $u $script:ReUrl
  if ($u -match '^http://' -and -not (Test-LocalHttp $u)) {
    Warn 'the control plane URL uses plain http:// to a non-local host -- tokens would travel in clear text. Use https://'
  }
}

# --- questions ---------------------------------------------------------------------
function Test-InputRedirected { try { return [Console]::IsInputRedirected } catch { return $false } }
function Read-InputLine([string]$Prompt) {
  if (Test-InputRedirected) {
    if ($Prompt) { [Console]::Error.Write($Prompt) }
    return [Console]::In.ReadLine()
  }
  return (Read-Host $Prompt)
}

# Ask VAR "question" [default] [-Secret] -- returns the value. A set variable is taken as is and never asked.
function Ask([string]$Var, [string]$Prompt, [string]$Default = '', [switch]$Secret) {
  $cur = [Environment]::GetEnvironmentVariable($Var)
  if ($cur) { return $cur }
  if ($Yes) {
    if (-not $Default) { Die "$Var is required: set it in the environment (it has no default)" }
    return $Default
  }
  $label = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
  $ans = ''
  if ($Secret -and -not (Test-InputRedirected)) {
    $sec = Read-Host $label -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $ans = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  } else {
    $ans = Read-InputLine "${label}: "
  }
  if (-not $ans) { $ans = $Default }
  if (-not $ans) { Die "$Var is required (or set it in the environment)" }
  return $ans
}

# Confirm "question" -- yes under -Yes; without a terminal and without -Yes it refuses.
function Confirm-Step([string]$Question) {
  if ($Yes) { return $true }
  if (Test-InputRedirected) { Die "not an interactive terminal -- pass -Yes to confirm: $Question" }
  $r = Read-Host "$Question [y/N]"
  return [bool]($r -match '^(y|yes)$')
}

# --- files and processes --------------------------------------------------------------
function Protect-File([string]$Path) {
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    if ($script:IsWin) {
      $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
      $null = & icacls.exe $Path '/inheritance:r' '/grant:r' "${me}:(F)" 2>&1
      if ($LASTEXITCODE -ne 0) { Warn "could not restrict $Path to your account (icacls exit $LASTEXITCODE) -- keep this file private" }
    } else {
      $null = & chmod 600 $Path 2>&1
    }
  } catch {
    Warn "could not restrict $Path to your account -- keep this file private"
  } finally {
    $ErrorActionPreference = $prev
  }
}
# A secret file is created empty and restricted first, then filled.
function Write-SecretText([string]$Path, [string]$Text) {
  if (-not (Test-Path -LiteralPath $Path)) { Write-Utf8 $Path '' }
  Protect-File $Path
  Write-Utf8 $Path $Text
}
function Read-SharedText([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return '' }
  try {
    $fs = New-Object System.IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { $sr = New-Object System.IO.StreamReader($fs); return $sr.ReadToEnd() } finally { $fs.Dispose() }
  } catch { return '' }
}
# Show the last lines of a log. Logs can hold keys (the agent prints the ssh owner key to its log on the
# first terminate-mode start), so long hex runs are masked before anything is shown.
function Show-LogTail([string]$Path, [int]$Count = 8) {
  $t = Read-SharedText $Path
  if (-not $t) { return }
  Write-Host "  --- last lines of $Path" -ForegroundColor Yellow
  $lines = @($t -split "`r?`n" | Where-Object { $_ -ne '' })
  $from = [Math]::Max(0, $lines.Count - $Count)
  for ($i = $from; $i -lt $lines.Count; $i++) {
    Write-Host ('  | ' + ($lines[$i] -replace '[0-9A-Fa-f]{32,}', '<hex-redacted>')) -ForegroundColor Yellow
  }
}
function Protect-Secrets([string]$Text, [string[]]$Secrets) {
  foreach ($s in $Secrets) { if ($s) { $Text = $Text.Replace($s, '<redacted>') } }
  return $Text
}

function Test-ProcAlive($ProcId) {
  $n = 0
  if (-not [int]::TryParse("$ProcId", [ref]$n) -or $n -le 0) { return $false }
  return [bool](Get-Process -Id $n -ErrorAction SilentlyContinue)
}
# A process is "ours" only if its name and start time equal what was recorded right after the start
# (a recycled pid or someone else's ct-agent never matches). No record: never killed.
function Get-ProcSig($ProcId) {
  $pr = Get-Process -Id $ProcId -ErrorAction SilentlyContinue
  if (-not $pr) { return '' }
  try { return ('{0}|{1}' -f $pr.ProcessName, $pr.StartTime.ToUniversalTime().Ticks) } catch { return '' }
}
function Get-SigFile([string]$PidFile) {
  return (Join-Path (Join-Path $script:Work 'run') ([IO.Path]::GetFileNameWithoutExtension($PidFile) + '.sig'))
}
function Read-PidFile([string]$PidFile) {
  if (-not (Test-Path -LiteralPath $PidFile)) { return '' }
  return ([IO.File]::ReadAllText($PidFile)).Trim()
}
function Save-PidSig([string]$PidFile) {
  $p = Read-PidFile $PidFile
  if (Test-ProcAlive $p) { Write-Utf8 (Get-SigFile $PidFile) (Get-ProcSig ([int]$p)) }
}
function Test-Ours([string]$PidFile) {
  $p = Read-PidFile $PidFile
  $sf = Get-SigFile $PidFile
  if (-not (Test-ProcAlive $p)) { return $false }
  if (-not (Test-Path -LiteralPath $sf)) { return $false }
  $rec = ([IO.File]::ReadAllText($sf)).Trim()
  return ($rec -and $rec -eq (Get-ProcSig ([int]$p)))
}
function Stop-PidFile([string]$PidFile) {
  if (-not (Test-Path -LiteralPath $PidFile)) { return }
  $p = Read-PidFile $PidFile
  $name = [IO.Path]::GetFileName($PidFile)
  if (Test-Ours $PidFile) {
    Stop-Process -Id ([int]$p) -Force -ErrorAction SilentlyContinue
    Ok "stopped pid $p ($name)"
  } elseif (Test-ProcAlive $p) {
    Warn "pid $p ($name) cannot be shown to be this script's process -- left running"
  }
  Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath (Get-SigFile $PidFile) -Force -ErrorAction SilentlyContinue
}
function Stop-Runs {
  $runDir = Join-Path $script:Work 'run'
  if (Test-Path -LiteralPath $runDir) {
    foreach ($f in @(Get-ChildItem -LiteralPath $runDir -Filter '*.pid' -ErrorAction SilentlyContinue)) { Stop-PidFile $f.FullName }
  }
  Stop-PidFile (Join-Path $script:Work 'ct-agent.pid')
}

# --- starting the CLI -----------------------------------------------------------------
function Quote-Arg([string]$a) {
  if ($a -eq '') { return '""' }
  if ($a -notmatch '[\s"]') { return $a }
  $q = $a -replace '(\\*)"', '$1$1\"'
  $q = $q -replace '(\\+)$', '$1$1'
  return '"' + $q + '"'
}
function Join-Args([string[]]$ArgList) {
  if (-not $ArgList) { return '' }
  return (($ArgList | ForEach-Object { Quote-Arg $_ }) -join ' ')
}
function New-StartInfo([string]$Exe, [string[]]$ArgList, [hashtable]$EnvVars, [string]$WorkDir) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = (Join-Args $ArgList)
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
  $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
  if ($WorkDir) { $psi.WorkingDirectory = $WorkDir }
  if ($EnvVars) { foreach ($k in $EnvVars.Keys) { $psi.EnvironmentVariables[[string]$k] = [string]$EnvVars[$k] } }
  return $psi
}
function Write-ProcInput($Proc, [string]$Text) {
  $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
  $s = $Proc.StandardInput.BaseStream
  $s.Write($bytes, 0, $bytes.Length)
  $s.Flush()
}
# Runs ct-agent to completion; secrets go in the environment, never in the argument list.
function Invoke-Cta([string[]]$ArgList, [hashtable]$EnvVars, [string]$InText) {
  $psi = New-StartInfo $script:Cta $ArgList $EnvVars $null
  $p = [System.Diagnostics.Process]::Start($psi)
  $so = $p.StandardOutput.ReadToEndAsync()
  $se = $p.StandardError.ReadToEndAsync()
  if ($InText) { Write-ProcInput $p $InText }
  $p.StandardInput.Close()
  $p.WaitForExit()
  return [pscustomobject]@{ Code = $p.ExitCode; Out = $so.Result; Err = $se.Result }
}
# Runs ct-agent attached to this console (the sign-in prints a URL and a code).
function Invoke-CtaConsole([string[]]$ArgList, [hashtable]$EnvVars) {
  $saved = @{}
  foreach ($k in $EnvVars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, [string]$EnvVars[$k]) }
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & $script:Cta @ArgList | Out-Host
    return $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prev
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
  }
}
# Starts ct-agent for the lifetime of this script, output going to files; stdin stays open until the caller
# closes it (the accepting side loses data on an edge before CADS-Tunnel v0.5.0 when its stdin ends, #299).
function Start-CtaFg([string[]]$ArgList, [hashtable]$EnvVars, [string]$OutFile, [string]$ErrFile) {
  $psi = New-StartInfo $script:Cta $ArgList $EnvVars $null
  $p = [System.Diagnostics.Process]::Start($psi)
  $fo = New-Object System.IO.FileStream($OutFile, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, 1)
  $fe = New-Object System.IO.FileStream($ErrFile, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, 1)
  $t1 = $p.StandardOutput.BaseStream.CopyToAsync($fo)
  $t2 = $p.StandardError.BaseStream.CopyToAsync($fe)
  $h = [pscustomobject]@{ Proc = $p; Streams = @($fo, $fe); Tasks = @($t1, $t2) }
  $script:Fg += , $h
  return $h
}
function Stop-Fg {
  foreach ($h in $script:Fg) {
    try { if (-not $h.Proc.HasExited) { $h.Proc.Kill() } } catch { }
    try { $null = $h.Proc.WaitForExit(3000) } catch { }
    foreach ($s in $h.Streams) { try { $s.Dispose() } catch { } }
  }
  $script:Fg = @()
}
# Runs a script block with extra process environment variables, then restores them.
function Invoke-WithEnv([hashtable]$EnvVars, [scriptblock]$Block) {
  $saved = @{}
  foreach ($k in $EnvVars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, [string]$EnvVars[$k]) }
  try { return (& $Block) } finally { foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
}
# Starts a long-running process that outlives this script (output to files, stdin from an empty file).
function Start-Resident([string]$Exe, [string[]]$ArgList, [hashtable]$EnvVars, [string]$OutFile, [string]$ErrFile, [string]$WorkDir) {
  $empty = Join-Path (Join-Path $script:Work 'run') 'empty.in'
  if (-not (Test-Path -LiteralPath $empty)) { Write-Utf8 $empty '' }
  $sp = @{
    FilePath = $Exe; PassThru = $true
    RedirectStandardInput = $empty; RedirectStandardOutput = $OutFile; RedirectStandardError = $ErrFile
  }
  if ($ArgList -and $ArgList.Count -gt 0) { $sp['ArgumentList'] = (Join-Args $ArgList) }
  if ($WorkDir) { $sp['WorkingDirectory'] = $WorkDir }
  if ($script:IsWin) { $sp['WindowStyle'] = 'Hidden' }
  $proc = Invoke-WithEnv $EnvVars { Start-Process @sp }
  return $proc
}
function Test-Port([string]$HostName, [int]$Port) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect($HostName, $Port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(1500)) { return $false }
    $c.EndConnect($ar)
    return $c.Connected
  } catch { return $false } finally { $c.Close() }
}
# Reads the first line a TCP service sends (an ssh banner), or '' within the timeout.
function Read-Banner([string]$HostName, [int]$Port, [int]$Seconds) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $c.Connect($HostName, $Port)
    $st = $c.GetStream()
    $st.ReadTimeout = $Seconds * 1000
    $sb = New-Object System.Text.StringBuilder
    while ($sb.Length -lt 255) {
      $b = $st.ReadByte()
      if ($b -lt 0 -or $b -eq 10) { break }
      [void]$sb.Append([char]$b)
    }
    return $sb.ToString().TrimEnd("`r")
  } catch { return '' } finally { $c.Close() }
}

# --- control plane (thin wrappers: the one place that talks HTTP) ----------------------
function Get-CpJson([string]$Url) { return (Invoke-RestMethod -Uri $Url -Method Get) }
function Get-CpBytes([string]$Url) { return ,((New-Object System.Net.WebClient).DownloadData($Url)) }
function Get-HttpCode([string]$Url, [int]$Seconds = 10) {
  try {
    $r = Invoke-WebRequest -Uri $Url -Method Get -UseBasicParsing -TimeoutSec $Seconds -MaximumRedirection 0
    return [int]$r.StatusCode
  } catch {
    $resp = $_.Exception.Response
    if ($resp) { return [int]$resp.StatusCode }
    return 0
  }
}
function Send-CpMember([string]$Url, [string]$Token, [string]$Body) {
  try {
    $r = Invoke-WebRequest -Uri $Url -Method Post -UseBasicParsing -ContentType 'application/json' `
      -Headers @{ Authorization = "Bearer $Token" } -Body $Body
    return [int]$r.StatusCode
  } catch {
    $resp = $_.Exception.Response
    if ($resp) { return [int]$resp.StatusCode }
    return 0
  }
}
function Send-Redeem([string]$Url, [string]$Token) {
  # no redirect is followed: the token is not sent anywhere else
  return (Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json' -MaximumRedirection 0 `
    -Body (ConvertTo-Json @{ token = $Token }))
}

# --- the CLI ------------------------------------------------------------------------
function Get-SetupPs1 {
  if ($env:CT_QS_SETUP_PS1) { return $env:CT_QS_SETUP_PS1 }
  $here = $PSScriptRoot
  if ($here -and (Test-Path -LiteralPath (Join-Path $here 'setup.ps1'))) { return (Join-Path $here 'setup.ps1') }
  $dest = Join-Path $script:Work 'setup.ps1'
  $url = if ($env:CT_QS_SETUP_URL) { $env:CT_QS_SETUP_URL } else { 'https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.ps1' }
  try { Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing } catch { Die 'could not download setup.ps1' }
  return $dest
}

# Runs setup.ps1 in the working directory; its output is shown with the tokens removed and kept in
# logs\setup.log. Returns the exit code; the tier it reports is left in $script:Tier.
function Invoke-Setup([string[]]$SetupArgs) {
  $s = Get-SetupPs1
  $log = Join-Path (Join-Path $script:Work 'logs') 'setup.log'
  $secrets = @($script:AgentToken, $script:AgentJoinToken)
  $exe = Get-ExePath
  $argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $s) + @($SetupArgs)
  $savedBoot = $env:CT_BOOTSTRAP
  $env:CT_BOOTSTRAP = $null
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  Push-Location $script:Work
  $lines = @()
  $rc = 1
  try {
    $lines = @(& $exe @argv 2>&1 | ForEach-Object {
      $t = Protect-Secrets "$_" $secrets
      Write-Host $t
      $t
    })
    $rc = $LASTEXITCODE
  } finally {
    Pop-Location
    $ErrorActionPreference = $prev
    $env:CT_BOOTSTRAP = $savedBoot
  }
  Write-Utf8 $log (($lines -join "`n") + "`n")
  $script:Tier = ''
  foreach ($l in $lines) { if ($l -match 'current tier:\s*(\S+)') { $script:Tier = $Matches[1] } }
  return $rc
}

function Initialize-Cli {
  $cmd = Get-Command ct-agent -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($cmd) { $script:Cta = $cmd.Source; Ok "ct-agent found: $($script:Cta)"; return }
  foreach ($n in @('ct-agent.exe', 'ct-agent')) {
    $f = Join-Path $script:Work $n
    if (Test-Path -LiteralPath $f) { $script:Cta = $f; Ok "ct-agent found: $f"; return }
  }
  $rc = Invoke-Setup @('-ClientOnly')
  if ($rc -ne 0) { Die 'installing the CLI failed' }
  foreach ($n in @('ct-agent.exe', 'ct-agent')) {
    $f = Join-Path $script:Work $n
    if (Test-Path -LiteralPath $f) { $script:Cta = $f }
  }
  if (-not $script:Cta) { Die "setup.ps1 -ClientOnly did not produce ct-agent.exe in $($script:Work)" }
  Ok "ct-agent installed in $($script:Work) (not on your PATH; nothing outside it was touched)"
}

# --- login and the bearer token -----------------------------------------------------
# The agent finds its stored login under CT_AGENT_LOGIN_TOKEN_FILE, CT_AGENT_STATE_DIR or HOME only.
# Windows sets none of them: point the first at the user profile, for this process and its children.
function Initialize-LoginEnv {
  if ($env:CT_AGENT_LOGIN_TOKEN_FILE -or $env:CT_AGENT_STATE_DIR -or $env:HOME) { return }
  $prof = if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
  if (-not $prof) { return }
  $env:CT_AGENT_LOGIN_TOKEN_FILE = Join-Path (Join-Path $prof '.ct-agent') 'oidc-token.json'
}
function Get-TokenFile {
  if ($env:CT_AGENT_LOGIN_TOKEN_FILE) { return $env:CT_AGENT_LOGIN_TOKEN_FILE }
  if ($env:CT_AGENT_STATE_DIR) { return (Join-Path $env:CT_AGENT_STATE_DIR 'oidc-token.json') }
  $h = if ($env:HOME) { $env:HOME } else { $env:USERPROFILE }
  return (Join-Path (Join-Path $h '.ct-agent') 'oidc-token.json')
}
function Test-HaveLogin {
  if ($env:CT_OIDC_TOKEN) { return $true }
  if ($env:CT_OIDC_TOKEN_FILE -and (Test-Path -LiteralPath $env:CT_OIDC_TOKEN_FILE) -and ((Get-Item -LiteralPath $env:CT_OIDC_TOKEN_FILE).Length -gt 0)) { return $true }
  $f = Get-TokenFile
  return [bool]((Test-Path -LiteralPath $f) -and ((Get-Item -LiteralPath $f).Length -gt 0))
}
function Assert-Login {
  if (Test-HaveLogin) { Ok 'login found -- no new sign-in needed (a stale one is refreshed on use)'; return }
  $issuer = Ask 'CT_OIDC_ISSUER' 'OIDC issuer (realm URL)' $script:DefaultIssuer
  Log 'sign-in: open the URL below in any browser and enter the code'
  $rc = Invoke-CtaConsole @('login') @{ CT_OIDC_ISSUER = $issuer }
  if ($rc -ne 0) { Die 'login failed' }
}
# The bearer token is used for one request header and not kept.
function Get-Bearer {
  $t = ''
  if ($env:CT_OIDC_TOKEN) { $t = $env:CT_OIDC_TOKEN }
  elseif ($env:CT_OIDC_TOKEN_FILE -and (Test-Path -LiteralPath $env:CT_OIDC_TOKEN_FILE) -and ((Get-Item -LiteralPath $env:CT_OIDC_TOKEN_FILE).Length -gt 0)) {
    $t = ([IO.File]::ReadAllText($env:CT_OIDC_TOKEN_FILE)) -replace '[ \r\n]', ''
  } else {
    $f = Get-TokenFile
    if (-not (Test-Path -LiteralPath $f) -or ((Get-Item -LiteralPath $f).Length -eq 0)) { return '' }
    try { $t = [string](([IO.File]::ReadAllText($f) | ConvertFrom-Json).access_token) } catch { return '' }
  }
  if ($t -cnotmatch $script:ReToken) { Warn 'the bearer token holds characters a token never has (quote, space, line break)'; return '' }
  return $t
}

# --- key material ---------------------------------------------------------------------
function Get-ExportValue([string]$File, [string]$Name) {
  if (-not (Test-Path -LiteralPath $File)) { return '' }
  foreach ($line in [IO.File]::ReadAllLines($File)) {
    if ($line -match ('^(export\s+)?' + [regex]::Escape($Name) + '=(.*)$')) { return $Matches[2].Trim().Trim("'").Trim('"') }
  }
  return ''
}
function Get-ExportMap([string]$File) {
  $m = @{}
  if (-not (Test-Path -LiteralPath $File)) { return $m }
  foreach ($line in [IO.File]::ReadAllLines($File)) {
    if ($line -match '^(export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $m[$Matches[2]] = $Matches[3].Trim().Trim("'").Trim('"') }
  }
  return $m
}
function Assert-Operator {
  $f = Join-Path $script:Work 'operator.env'
  if ((Test-Path -LiteralPath $f) -and (Get-ExportValue $f 'CT_CHANNEL_OPERATOR_KEY')) {
    Ok "operator key found in $f -- reusing it"
  } else {
    $r = Invoke-Cta @('channel', 'operator-init') @{} ''
    if ($r.Code -ne 0) { Die "operator-init failed: $($r.Err)" }
    Write-SecretText $f $r.Out
    Ok "operator key created ($f, restricted to your account)"
  }
  $script:OperatorKey = Get-ExportValue $f 'CT_CHANNEL_OPERATOR_KEY'
  $script:OperatorPub = ''
  foreach ($line in [IO.File]::ReadAllLines($f)) {
    if ($line -match 'operator_pubkey = ([0-9a-f]{64})') { $script:OperatorPub = $Matches[1]; break }
  }
  if (-not (Test-Hex $script:OperatorPub)) { Die "no operator_pubkey line in $f" }
}
function Assert-Member([string]$SideName) {
  $d = Join-Path $script:Work $SideName
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  $f = Join-Path $d 'member.env'
  if ((Test-Path -LiteralPath $f) -and (Get-ExportValue $f 'CT_CHANNEL_HOLDER_KEY')) {
    Ok "$SideName identity found in $f -- reusing it"
  } else {
    $r = Invoke-Cta @('channel', 'init') @{} ''
    if ($r.Code -ne 0) { Die "channel init failed: $($r.Err)" }
    Write-SecretText $f $r.Out
    Ok "$SideName identity created ($f, restricted to your account)"
  }
}
function Get-Holder([string]$SideName) { return (Get-ExportValue (Join-Path (Join-Path $script:Work $SideName) 'member.env') 'CT_CHANNEL_HOLDER_PUBKEY') }
function Get-Noise([string]$SideName) { return (Get-ExportValue (Join-Path (Join-Path $script:Work $SideName) 'member.env') 'CT_CHANNEL_NOISE_PUBKEY') }
function Get-OtherSide([string]$SideName) { if ($SideName -eq 'accept') { return 'initiate' } else { return 'accept' } }

# material <side> <peer holder> -> <work>\<side>\material.txt (public values only)
function Save-Material([string]$SideName, [string]$PeerHolder) {
  $d = Join-Path $script:Work $SideName
  $e = Get-ExportMap (Join-Path $d 'member.env')
  $e['CT_CHANNEL_OPERATOR_PUBKEY'] = $script:OperatorPub
  $e['CT_CHANNEL_BRIDGE_HOLDER'] = $PeerHolder
  $r = Invoke-Cta @('channel', 'member-material') $e ''
  if ($r.Code -ne 0) { Die "member-material failed for ${SideName}: $($r.Err)" }
  Write-Utf8 (Join-Path $d 'material.txt') $r.Out
}
function Get-Material([string]$SideName, [string]$Key) {
  $f = Join-Path (Join-Path $script:Work $SideName) 'material.txt'
  if (-not (Test-Path -LiteralPath $f)) { return '' }
  foreach ($line in [IO.File]::ReadAllLines($f)) {
    if ($line -match ('^' + [regex]::Escape($Key) + '\s*=\s*([0-9a-f]+)')) { return $Matches[1] }
  }
  return ''
}

# --- control plane: register, add member, grant ----------------------------------------
function Register-Channel([string]$ChannelId) {
  $tries = 0
  while ($true) {
    $argv = @('channel', 'register')
    if ($Rekey -or $env:CT_CHANNEL_REKEY -eq '1') { $argv += '--rekey' }
    $r = Invoke-Cta $argv @{ CT_AGENT_CP_URL = $script:Cp; CT_CHANNEL_ID = $ChannelId; CT_CHANNEL_OPERATOR_KEY = $script:OperatorKey } ''
    if ($r.Code -eq 0) { Ok 'channel registered (an existing identical registration is fine)'; return }
    $msg = ($r.Out + $r.Err).Trim()
    if ($msg) { Write-Host $msg -ForegroundColor Yellow }
    if ($msg -match '(?i)ct-agent login|401|unauthori[sz]ed|not set and no stored login' -and $tries -eq 0) {
      $tries = 1
      Warn 'the sign-in is missing or stale -- signing in once more'
      $issuer = if ($env:CT_OIDC_ISSUER) { $env:CT_OIDC_ISSUER } else { $script:DefaultIssuer }
      $rc = Invoke-CtaConsole @('login') @{ CT_OIDC_ISSUER = $issuer }
      if ($rc -ne 0) { Die 'login failed' }
      continue
    }
    if ($msg -match '409') {
      $script:Hint = "this channel is registered under a different operator key. If you lost $($script:Work)\operator.env, re-run with -Rekey (every grant signed by the old key stops verifying)"
    } else {
      $script:Hint = 'read the message above; if it names the sign-in, run: $env:CT_OIDC_ISSUER=''<issuer>''; ct-agent login'
    }
    Die 'channel register failed'
  }
}

function Add-ChannelMember([string]$SideName, [string]$ChannelId, [string]$Holder, [string]$Noise, [string]$Attest) {
  $tries = 0
  $body = '{"holder":"' + $Holder + '","noise_pubkey":"' + $Noise + '","noise_attestation":"' + $Attest + '"}'
  while ($true) {
    $tok = Get-Bearer
    if (-not $tok) { Die 'no bearer token found -- run: $env:CT_OIDC_ISSUER=''<issuer>''; ct-agent login' }
    $code = Send-CpMember "$($script:Cp)/me/channels/$ChannelId/members" $tok $body
    $tok = ''
    if ($code -in 200, 201, 204) { Ok "member '$SideName' added"; return }
    if ($code -eq 409) { Ok "member '$SideName' was already added (409) -- continuing"; return }
    if ($code -eq 401) {
      if ($tries -eq 0) {
        $tries = 1
        Warn 'the token was refused (they live only minutes) -- refreshing it'
        $null = Invoke-Cta @('channel', 'register') @{ CT_AGENT_CP_URL = $script:Cp; CT_CHANNEL_ID = $ChannelId; CT_CHANNEL_OPERATOR_KEY = $script:OperatorKey } ''
        continue
      }
      $script:Hint = 'sign in again and re-run: $env:CT_OIDC_ISSUER=''<issuer>''; ct-agent login'
      Die "adding member '$SideName' was refused with 401"
    }
    $script:Hint = "the control plane answered $code; check that the channel is registered under your account and the attestation matches"
    Die "adding member '$SideName' failed (HTTP $code)"
  }
}

function Publish-Grant([string]$SideName, [string]$ChannelId, [string]$Holder, [string]$Direction) {
  $gdir = Join-Path $script:Work 'grants'
  $f = Join-Path $gdir "$SideName.grant"
  $m = Join-Path $gdir "$SideName.meta"
  if ((Test-Path -LiteralPath $f) -and (Test-Path -LiteralPath $m)) {
    $mch = ''; $mexp = 0; $mop = ''
    foreach ($line in [IO.File]::ReadAllLines($m)) {
      if ($line -match '^channel=(.*)$') { $mch = $Matches[1] }
      elseif ($line -match '^expires=([0-9]+)$') { $mexp = [int64]$Matches[1] }
      elseif ($line -match '^operator=(.*)$') { $mop = $Matches[1] }
    }
    if ($mch -eq $ChannelId -and $mop -eq $script:OperatorPub -and -not ($Rekey -or $env:CT_CHANNEL_REKEY -eq '1') -and $mexp -gt ((Get-Now) + 600)) {
      Ok "grant for '$SideName' still valid -- reusing it"
      return
    }
    Warn "grant for '$SideName' is expired, for another channel or operator key, or -Rekey was given -- signing a new one"
  }
  $hours = Get-EnvInt 'CT_QS_GRANT_HOURS' 24
  $exp = (Get-Now) + $hours * 3600
  $r = Invoke-Cta @('channel', 'grant') @{
    CT_CHANNEL_OPERATOR_KEY = $script:OperatorKey; CT_GRANT_CHANNEL = $ChannelId; CT_GRANT_MEMBER_HOLDER = $Holder
    CT_GRANT_DIRECTION = $Direction; CT_GRANT_EXPIRES = [string]$exp
  } ''
  if ($r.Code -ne 0) { Die "signing the grant for '$SideName' failed: $($r.Err)" }
  Write-SecretText $f ($r.Out.Trim() + "`n")
  Write-Utf8 $m ("channel=$ChannelId`nexpires=$exp`noperator=$($script:OperatorPub)`n")
  Ok "grant for '$SideName' signed (valid $hours h)"
}

# --- edge values from the control plane -------------------------------------------------
function Get-EdgeValues {
  try { $ni = Get-CpJson "$($script:Cp)/network-info" } catch { Die "could not read $($script:Cp)/network-info" }
  $hostName = Get-HostOf $script:Cp
  $bp = "$($ni.channel_broker_port)"; $rp = "$($ni.channel_relay_port)"; $gp = "$($ni.channel_relay_gate_port)"
  if (-not $bp -or -not $rp) { Die "$($script:Cp)/network-info does not list channel_broker_port / channel_relay_port -- is this a CADS-Tunnel control plane?" }
  try { $bytes = Get-CpBytes "$($script:Cp)/pki/ca" } catch { Die "could not read $($script:Cp)/pki/ca" }
  if (-not $bytes -or $bytes.Length -eq 0) { Die "$($script:Cp)/pki/ca returned nothing" }
  $ca = ([BitConverter]::ToString($bytes)).Replace('-', '').ToLower()
  $front = if ($gp) { $gp } else { '443' }
  $script:EdgeBroker = "${hostName}:$bp"
  $script:EdgeRelay = "${hostName}:$rp"
  $script:EdgeFront = "${hostName}:$front"
  $script:EdgeCaHex = $ca
  Ok "edge: $hostName (broker $bp, relay $rp, front door $front), CA $($ca.Length) hex chars"
}

# Both members check the peer's grant against the operator public key. The script knows it (operator.env on
# a single machine, the pasted operator block on the member side) and hands it to every member it starts.
function Assert-OperatorPub {
  $p = "$($script:OperatorPub)"
  if (-not $p -or $p -cnotmatch '^[0-9a-f]+$') {
    Die "the operator public key is unknown here, so the members could not check each other's grant. Single machine: run the operator step first ($($script:Work)\operator.env). Several machines: paste the operator block first"
  }
  if ($p.Length -ne 64) { Die "the operator public key must be 64 hex characters (got $($p.Length))" }
}
# The environment a member runs with: its keys, its grant and the edge settings.
function Get-SideEnv([string]$SideName) {
  Assert-OperatorPub
  $e = Get-ExportMap (Join-Path (Join-Path $script:Work $SideName) 'member.env')
  $e['CT_CHANNEL_BROKER'] = $script:EdgeBroker
  $e['CT_CHANNEL_RELAY'] = $script:EdgeRelay
  $e['CT_CHANNEL_FRONT_DOOR'] = $script:EdgeFront
  $e['CT_CHANNEL_FRONT_DOOR_CERT'] = $script:EdgeCaHex
  $e['CT_CHANNEL_FRONT_DOOR_ONLY'] = '1'
  $e['CT_CHANNEL_RELAY_ONLY'] = '1'
  $e['CT_CHANNEL_GRANT'] = (([IO.File]::ReadAllText((Join-Path (Join-Path $script:Work 'grants') "$SideName.grant"))) -replace '[ \r\n]', '')
  $e['CT_CHANNEL_OPERATOR_PUBKEY'] = $script:OperatorPub
  return $e
}

# --- the pasted blocks (several machines) -----------------------------------------------
# One line per fact:  ctq1 <operator|accept|initiate> <pubkey|holder|noise|channel|attest|grant> <hex>
# Blocks are public values (and the grant); pasting them in any order, any number of times, is fine.
function Add-InboxLine([string]$Line) {
  if (-not ($Line -match 'ctq1\s+(operator|accept|initiate)\s+(pubkey|holder|noise|channel|attest|grant)\s+([0-9a-fA-F]+)')) { return $false }
  $who = $Matches[1]; $key = $Matches[2]; $val = $Matches[3].ToLower()
  $len = 64
  if ($key -eq 'attest') { $len = 128 } elseif ($key -eq 'grant') { $len = 0 }
  if ($len -ne 0 -and $val.Length -ne $len) { Warn "ignored a '$who $key' line: expected $len hex characters, got $($val.Length)"; return $true }
  if ($len -eq 0 -and $val.Length -lt 64) { Warn 'ignored a short grant line'; return $true }
  $entry = "ctq1 $who $key $val"
  $existing = @()
  if (Test-Path -LiteralPath $script:InboxFile) { $existing = @([IO.File]::ReadAllLines($script:InboxFile)) }
  if ($existing -notcontains $entry) { [IO.File]::AppendAllText($script:InboxFile, $entry + "`n") }
  return $true
}
function Get-InboxValue([string]$Who, [string]$Key) {
  $v = ''
  if (-not (Test-Path -LiteralPath $script:InboxFile)) { return '' }
  foreach ($line in [IO.File]::ReadAllLines($script:InboxFile)) {
    $f = $line -split ' '
    if ($f.Count -ge 4 -and $f[0] -eq 'ctq1' -and $f[1] -eq $Who -and $f[2] -eq $Key) { $v = $f[3] }
  }
  return $v
}
function Get-InboxMissing([string[]]$Needs) {
  foreach ($n in $Needs) {
    $parts = $n -split ':'
    if (-not (Get-InboxValue $parts[0] $parts[1])) { return $n }
  }
  return ''
}
# Collect "<what to paste>" who:key ... -- waits until every who:key is known
function Receive-Blocks([string]$What, [string[]]$Needs) {
  if ($script:InboxSource -and (Test-Path -LiteralPath $script:InboxSource)) {
    foreach ($line in [IO.File]::ReadAllLines($script:InboxSource)) { $null = Add-InboxLine $line }
  }
  if (-not (Get-InboxMissing $Needs)) { Ok "already have everything from $What (inbox.txt)"; return }
  if ($Yes) { Die "missing from ${What}: $(Get-InboxMissing $Needs) -- pass the blocks with -Inbox FILE" }
  Log "paste $What now (all 'ctq1 ...' lines; other text is ignored; it continues by itself once complete)"
  while (Get-InboxMissing $Needs) {
    $line = Read-InputLine ''
    if ($null -eq $line) { Die "input ended but still missing from ${What}: $(Get-InboxMissing $Needs)" }
    $null = Add-InboxLine $line
  }
  Ok "received everything from $What"
}
function Show-Block([string]$Title, [string[]]$Lines) {
  Write-Host ''
  Write-Host "-------- $Title --------"
  foreach ($l in $Lines) { Write-Host $l }
  Write-Host '-------- end --------'
}

# --- common start for channel commands ---------------------------------------------------
function Start-ChannelCommon {
  Set-Stage 'settings' 'set the variable named in the message and re-run'
  $cp = Ask 'CT_AGENT_CP_URL' 'Control plane' $script:DefaultCp
  $script:Cp = $cp.TrimEnd('/')
  Assert-CpUrl $script:Cp
  if ($env:CT_QS_GRANT_HOURS -and $env:CT_QS_GRANT_HOURS -notmatch '^[0-9]+$') { Die 'CT_QS_GRANT_HOURS must be a whole number of hours' }
  Set-Stage 'install the CLI' 'install ct-agent or let setup.ps1 do it, then re-run'
  Initialize-Cli
}
function Show-ForwardWarning {
  Warn 'The TCP forward is opt-in and off by default. Read the current limits of grant revocation for running'
  Warn "forwarded streams first (docs/channel.md, section 'TCP forward over a paired channel'; ct-agent#45)."
  Warn 'Do not enable it in production unless that section says it is safe for your case.'
}

# --- stop what this script started --------------------------------------------------------
function Invoke-Clean {
  $w = $script:Work
  if (-not (Test-Path -LiteralPath (Join-Path $w '.ct-quickstart'))) { Die "$w was not created by this script (no .ct-quickstart marker) -- refusing to remove it" }
  $profileDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
  if ($w.TrimEnd('\', '/') -eq [IO.Path]::GetPathRoot($w).TrimEnd('\', '/') -or ($profileDir -and $w.TrimEnd('\', '/') -eq $profileDir.TrimEnd('\', '/'))) { Die "refusing to remove $w" }
  if (-not (Confirm-Step "Stop what runs from $w and delete the files this script created there (keys, grants, logs)?")) { Die 'aborted' }
  Stop-Runs
  # a tunnel started with -Docker runs as the 'ct-agent' container, not a pid Stop-Runs can find --
  # .ct-docker (written by Start-TunnelAgent) is the only record that this workdir ever started one.
  if ((Test-Path -LiteralPath (Join-Path $w '.ct-docker')) -and (Get-Command docker -ErrorAction SilentlyContinue)) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $null = & docker rm -f ct-agent 2>&1 } finally { $ErrorActionPreference = $prev }
  }
  foreach ($x in @('logs', 'run', 'grants', 'accept', 'initiate', 'site', 'ct-agent-cert', '.ct-agent-state',
      'operator.env', 'inbox.txt', 'received.txt', '.env', '.env.bak', '.env.new', 'ct-agent', 'ct-agent.exe', 'setup.ps1',
      'ssh-owner.key', 'ssh-owner.key.new', 'ct-agent.pid', 'ct-agent.log', 'ct-agent.err.log', 'ct-agent-cert.log',
      'ct-agent-cert.err.log', '.ct-quickstart', '.ct-docker')) {
    $t = Join-Path $w $x
    if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
  }
  $left = @(Get-ChildItem -LiteralPath $w -Force -ErrorAction SilentlyContinue)
  if ($left.Count -eq 0) {
    Remove-Item -LiteralPath $w -Force -ErrorAction SilentlyContinue
    $script:DoneMsg = "removed $w. Not touched: your login (ct-agent login), ~\.ssh, and the channel registration at the control plane."
  } else {
    $script:DoneMsg = "removed the files this script created in $w; the directory stays because it holds other files. Your login, ~\.ssh and the channel registration were not touched."
  }
}

# =============================================================================================
# channel / ssh-channel
# =============================================================================================
function Read-ForwardQuestions {
  if ($script:Forward) {
    $script:FwdTarget = Ask 'CT_QS_FORWARD_TARGET' 'What may the forward reach (host:port on the accepting machine)' '127.0.0.1:22'
    $script:LocalPort = Ask 'CT_QS_LOCAL_PORT' 'Local port for ssh on the initiating side' '2222'
    if ($script:LocalPort -notmatch '^[0-9]+$') { Die 'CT_QS_LOCAL_PORT must be a port number' }
    Assert-Shape 'CT_QS_FORWARD_TARGET' $script:FwdTarget $script:ReOrigin
  }
}

# --- one machine: operator, A and B -------------------------------------------------------
function Invoke-ChannelSingle {
  Read-ForwardQuestions
  Set-Stage 'login' 'run: $env:CT_OIDC_ISSUER=''<issuer>''; ct-agent login   (then re-run)'
  Assert-Login
  Set-Stage 'operator key' "check that $($script:Work) is writable"
  Assert-Operator
  Set-Stage 'member identities' "check that $($script:Work) is writable"
  Assert-Member 'accept'; Assert-Member 'initiate'
  $ha = Get-Holder 'accept'; $hb = Get-Holder 'initiate'
  if (-not (Test-Hex $ha) -or -not (Test-Hex $hb)) { Die "member.env files hold no holder pubkey -- delete $($script:Work)\accept and $($script:Work)\initiate and re-run" }
  Save-Material 'accept' $hb
  Save-Material 'initiate' $ha
  $script:Ch = Get-Material 'accept' 'channel_id'
  if (-not $script:Ch -or $script:Ch -ne (Get-Material 'initiate' 'channel_id')) { Die 'the two members derived different channel ids' }
  Ok "channel id $(Get-Sha8 $script:Ch)... (the same for both members)"

  Set-Stage 'register the channel' 'sign in (ct-agent login) and re-run; a 409 means a different operator key owns this id (see -Rekey)'
  Register-Channel $script:Ch
  Set-Stage 'add both members' 'a 401 means the token expired: re-run; any other code is printed above'
  Add-ChannelMember 'accept' $script:Ch $ha (Get-Material 'accept' 'noise_pubkey') (Get-Material 'accept' 'noise_attestation')
  Add-ChannelMember 'initiate' $script:Ch $hb (Get-Material 'initiate' 'noise_pubkey') (Get-Material 'initiate' 'noise_attestation')
  Set-Stage 'sign the grants' "check the operator key in $($script:Work)\operator.env"
  Publish-Grant 'accept' $script:Ch $ha 'accept'
  Publish-Grant 'initiate' $script:Ch $hb 'initiate'
  Set-Stage 'edge values' "check that $($script:Cp)/network-info and $($script:Cp)/pki/ca answer"
  Get-EdgeValues

  if ($script:Forward) { Invoke-SshChannelRunSingle } else { Invoke-ChannelRunSingle }
}

function Invoke-ChannelRunSingle {
  $msg = "hello from B $(Get-Now)-$PID"
  $recv = Join-Path $script:Work 'received.txt'
  $logs = Join-Path $script:Work 'logs'
  $waitFor = Get-EnvInt 'CT_QS_WAIT' 90
  Write-Utf8 $recv ''
  Assert-OperatorPub
  Set-Stage 'start member A (accept)' "see $logs\accept.log; 'refused the channel join' means the member add did not take effect"
  $ea = Get-SideEnv 'accept'; $ea['CT_CHANNEL_ROLE'] = 'accept'
  # A's stdin stays open (never written, never closed) until this script ends.
  $a = Start-CtaFg @('channel') $ea $recv (Join-Path $logs 'accept.log')
  $apidFile = Join-Path (Join-Path $script:Work 'run') 'accept.pid'
  Write-Utf8 $apidFile ([string]$a.Proc.Id)
  Start-Sleep -Seconds (Get-EnvInt 'CT_QS_A_HEAD_START' 5)
  if ($a.Proc.HasExited) { Show-LogTail (Join-Path $logs 'accept.log'); Die 'member A exited right after start' }
  Save-PidSig $apidFile
  Ok 'member A is waiting at the edge'

  Set-Stage 'send the test line from B (initiate)' "see $logs\initiate.log; A's log is $logs\accept.log"
  $eb = Get-SideEnv 'initiate'; $eb['CT_CHANNEL_ROLE'] = 'initiate'
  $b = Start-CtaFg @('channel') $eb (Join-Path $logs 'initiate.out') (Join-Path $logs 'initiate.log')
  Write-ProcInput $b.Proc ($msg + "`n")
  $b.Proc.StandardInput.Close()
  $deadline = (Get-Now) + $waitFor
  while ((Get-Now) -lt $deadline) {
    if ((Read-SharedText $recv).Contains($msg)) {
      $script:DoneMsg = "member B's line arrived at member A, end-to-end encrypted: '$msg' (in $recv)"
      return
    }
    if ($a.Proc.HasExited) { Show-LogTail (Join-Path $logs 'accept.log'); Die 'member A stopped before the line arrived' }
    if ($b.Proc.HasExited -and -not (Read-SharedText $recv).Contains($msg)) {
      Start-Sleep -Seconds 2   # B may have finished a moment before A flushed
      if ((Read-SharedText $recv).Contains($msg)) { continue }
      Show-LogTail (Join-Path $logs 'initiate.log'); Show-LogTail (Join-Path $logs 'accept.log')
      Die 'member B ended without the line arriving at A'
    }
    Start-Sleep -Seconds 1
  }
  Show-LogTail (Join-Path $logs 'initiate.log'); Show-LogTail (Join-Path $logs 'accept.log')
  Die "no line arrived within ${waitFor}s"
}

function Invoke-SshChannelRunSingle {
  $port = $script:LocalPort; $tgt = $script:FwdTarget
  $waitFor = Get-EnvInt 'CT_QS_WAIT' 90
  $run = Join-Path $script:Work 'run'; $logs = Join-Path $script:Work 'logs'
  Assert-OperatorPub
  $user = Ask 'CT_QS_SSH_USER' 'Login name for ssh on the accepting machine' ([Environment]::UserName)
  $paf = Join-Path $run 'accept.pid'; $pbf = Join-Path $run 'initiate.pid'
  Set-Stage "start member A (accept, serving, forward allowed to $tgt)" "see $logs\accept.log"
  $cfg = Join-Path $run 'forward.cfg'
  $want = "$tgt $port"
  if ((Test-Path -LiteralPath $cfg) -and (([IO.File]::ReadAllText($cfg)).Trim() -ne $want)) {
    Warn "the forward target or port changed ($(([IO.File]::ReadAllText($cfg)).Trim()) -> $want) -- restarting both members"
    Stop-PidFile $paf; Stop-PidFile $pbf
  }
  Write-Utf8 $cfg ($want + "`n")
  if (Test-Ours $paf) { Ok "member A already running (pid $(Read-PidFile $paf))" } else {
    $old = Read-PidFile $paf
    if (Test-ProcAlive $old) { Warn "pid $old in accept.pid is not this script's process -- starting a new member A" }
    $ea = Get-SideEnv 'accept'
    $ea['CT_CHANNEL_ROLE'] = 'accept'; $ea['CT_CHANNEL_SERVE'] = '1'; $ea['CT_CHANNEL_FORWARD_ALLOW'] = $tgt
    $pa = Start-Resident $script:Cta @('channel') $ea (Join-Path $logs 'accept.out') (Join-Path $logs 'accept.log') $null
    Write-Utf8 $paf ([string]$pa.Id)
    Start-Sleep -Seconds (Get-EnvInt 'CT_QS_A_HEAD_START' 5)
    if (-not (Test-ProcAlive $pa.Id)) { Show-LogTail (Join-Path $logs 'accept.log'); Die 'member A exited right after start' }
    Save-PidSig $paf
  }
  Set-Stage "start member B (initiate, listener on 127.0.0.1:$port)" "see $logs\initiate.log; stop everything with: $PSCommandPath -Clean"
  if (Test-Ours $pbf) { Ok "member B already running (pid $(Read-PidFile $pbf))" } else {
    $old = Read-PidFile $pbf
    if (Test-ProcAlive $old) { Warn "pid $old in initiate.pid is not this script's process -- starting a new member B" }
    Write-Utf8 (Join-Path $logs 'initiate.out') ''
    $eb = Get-SideEnv 'initiate'
    $eb['CT_CHANNEL_ROLE'] = 'initiate'; $eb['CT_CHANNEL_FORWARD'] = "127.0.0.1:$port=$tgt"
    $pb = Start-Resident $script:Cta @('channel') $eb (Join-Path $logs 'initiate.out') (Join-Path $logs 'initiate.log') $null
    Write-Utf8 $pbf ([string]$pb.Id)
  }
  $deadline = (Get-Now) + $waitFor
  $needle = "CT_CHANNEL_FORWARD 127.0.0.1:$port"
  while (-not ((Read-SharedText (Join-Path $logs 'initiate.out')).Contains($needle) -or (Read-SharedText (Join-Path $logs 'initiate.log')).Contains($needle))) {
    if (-not (Test-ProcAlive (Read-PidFile $pbf))) { Show-LogTail (Join-Path $logs 'initiate.log'); Die 'member B stopped before the listener came up' }
    if ((Get-Now) -ge $deadline) { Show-LogTail (Join-Path $logs 'initiate.log'); Die "the listener did not come up within ${waitFor}s" }
    Start-Sleep -Seconds 1
  }
  Save-PidSig $pbf
  Ok "listener is up on 127.0.0.1:$port"
  Set-Stage 'probe the forward' "make sure sshd listens on the target ($tgt) of the accepting side"
  $banner = ''
  if (Test-Port '127.0.0.1' ([int]$port)) { $banner = Read-Banner '127.0.0.1' ([int]$port) 10 }
  if ($banner -like 'SSH-*') {
    Ok "sshd answered through the channel: $banner"
  } else {
    Show-LogTail (Join-Path $logs 'accept.log'); Show-LogTail (Join-Path $logs 'initiate.log')
    Die "the forward carried no data from the far side (no ssh banner). The local port being open is not enough: see the agent logs above, and check that sshd listens on $tgt of the accepting side"
  }
  $script:DoneMsg = "the forward is up. Connect with:  ssh -p $port -o HostKeyAlias=ct-channel-$(Get-Sha8 $script:Ch) $user@127.0.0.1`n  Stop it with:  $PSCommandPath -Clean   (the first ssh asks to confirm the host key of the accepting machine, not of this one)"
}

# --- several machines -----------------------------------------------------------------------
function Invoke-ChannelOperator {
  Set-Stage 'login' 'run: $env:CT_OIDC_ISSUER=''<issuer>''; ct-agent login   (then re-run)'
  Assert-Login
  Set-Stage 'operator key' "check that $($script:Work) is writable"
  Assert-Operator
  Show-Block 'operator block: send this to BOTH members (public value)' @("ctq1 operator pubkey $($script:OperatorPub)")
  Set-Stage "wait for both members' material" "ask each member to run: $PSCommandPath $($script:Cmd) -Role member and paste back the 'material' block"
  Receive-Blocks "both members (their 'material' blocks)" @('accept:channel', 'accept:holder', 'accept:noise', 'accept:attest', 'initiate:channel', 'initiate:holder', 'initiate:noise', 'initiate:attest')
  $script:Ch = Get-InboxValue 'accept' 'channel'
  if ($script:Ch -ne (Get-InboxValue 'initiate' 'channel')) { Die "the members report different channel ids -- they used different operator or peer values; delete $($script:InboxFile) and start over" }
  Set-Stage 'register the channel' 'sign in (ct-agent login) and re-run; a 409 means a different operator key owns this id (see -Rekey)'
  Register-Channel $script:Ch
  Set-Stage 'add both members' 'a 401 means the token expired: re-run; any other code is printed above'
  Add-ChannelMember 'accept' $script:Ch (Get-InboxValue 'accept' 'holder') (Get-InboxValue 'accept' 'noise') (Get-InboxValue 'accept' 'attest')
  Add-ChannelMember 'initiate' $script:Ch (Get-InboxValue 'initiate' 'holder') (Get-InboxValue 'initiate' 'noise') (Get-InboxValue 'initiate' 'attest')
  Set-Stage 'sign the grants' "check the operator key in $($script:Work)\operator.env"
  Publish-Grant 'accept' $script:Ch (Get-InboxValue 'accept' 'holder') 'accept'
  Publish-Grant 'initiate' $script:Ch (Get-InboxValue 'initiate' 'holder') 'initiate'
  $gdir = Join-Path $script:Work 'grants'
  $hours = Get-EnvInt 'CT_QS_GRANT_HOURS' 24
  Show-Block "grant block: send to the members (each uses its own line; valid $hours h)" @(
    ('ctq1 accept grant ' + (([IO.File]::ReadAllText((Join-Path $gdir 'accept.grant'))) -replace '[ \r\n]', '')),
    ('ctq1 initiate grant ' + (([IO.File]::ReadAllText((Join-Path $gdir 'initiate.grant'))) -replace '[ \r\n]', '')))
  $script:DoneMsg = 'both members are added and have their grants. Tell them to paste the grant block; the accepting side must be started first.'
}

function Invoke-ChannelMember {
  $fwdHint = if ($script:Forward) { ', the one running sshd' } else { '' }
  $sideName = Ask 'CT_QS_SIDE' "Which side is this machine (accept = starts first$fwdHint / initiate)" ''
  if ($sideName -ne 'accept' -and $sideName -ne 'initiate') { Die 'CT_QS_SIDE must be accept or initiate' }
  $peer = Get-OtherSide $sideName
  Read-ForwardQuestions
  Set-Stage 'member identity' "check that $($script:Work) is writable"
  Assert-Member $sideName
  Show-Block 'hello block: send to the operator and to the other member (public values)' @(
    "ctq1 $sideName holder $(Get-Holder $sideName)", "ctq1 $sideName noise $(Get-Noise $sideName)")
  Set-Stage 'wait for the operator block and the other member''s hello' "paste the lines the operator and the $peer member printed"
  Receive-Blocks "the operator and the $peer member" @('operator:pubkey', "${peer}:holder")
  $script:OperatorPub = Get-InboxValue 'operator' 'pubkey'
  Save-Material $sideName (Get-InboxValue $peer 'holder')
  $script:Ch = Get-Material $sideName 'channel_id'
  Show-Block 'material block: send to the operator (public values)' @(
    "ctq1 $sideName channel $($script:Ch)", "ctq1 $sideName holder $(Get-Material $sideName 'holder_pubkey')",
    "ctq1 $sideName noise $(Get-Material $sideName 'noise_pubkey')", "ctq1 $sideName attest $(Get-Material $sideName 'noise_attestation')")
  Set-Stage 'wait for the grant' 'the operator prints the grant block when both material blocks arrived'
  Receive-Blocks 'the operator (the grant block)' @("${sideName}:grant")
  Write-SecretText (Join-Path (Join-Path $script:Work 'grants') "$sideName.grant") ((Get-InboxValue $sideName 'grant') + "`n")
  Set-Stage 'edge values' "check that $($script:Cp)/network-info and $($script:Cp)/pki/ca answer"
  Get-EdgeValues
  Start-MemberRun $sideName
}

# Runs a member attached to this console, retrying while the operator may not have finished adding the members.
function Invoke-MemberOnce([string]$SideName, [hashtable]$EnvVars, [string]$LogFile, [string]$InText, [string]$OutFile) {
  $psi = New-StartInfo $script:Cta @('channel') $EnvVars $null
  $p = [System.Diagnostics.Process]::Start($psi)
  $se = $p.StandardError.ReadToEndAsync()
  if ($InText) { Write-ProcInput $p $InText; $p.StandardInput.Close() }
  else { try { if ([Console]::IsInputRedirected) { $p.StandardInput.Close() } } catch { } }
  $outText = New-Object System.Text.StringBuilder
  while (-not $p.StandardOutput.EndOfStream) {
    $line = $p.StandardOutput.ReadLine()
    Write-Host $line
    [void]$outText.AppendLine($line)
  }
  $p.WaitForExit()
  $err = $se.Result
  Write-Utf8 $LogFile $err
  if ($OutFile) { Write-Utf8 $OutFile $outText.ToString() }
  return $p.ExitCode
}
function Start-MemberRun([string]$SideName) {
  $tries = Get-EnvInt 'CT_QS_RETRIES' 6
  $i = 1
  $logs = Join-Path $script:Work 'logs'
  Assert-OperatorPub
  Set-Stage "start the $SideName side" "see $logs\$SideName.log; 'refused the channel join' means the operator has not added you yet or the grant expired"
  $e = Get-SideEnv $SideName
  $e['CT_CHANNEL_ROLE'] = $SideName
  $logFile = Join-Path $logs "$SideName.log"
  if ($SideName -eq 'accept') {
    $outFile = $null
    if ($script:Forward) {
      Ok "accepting side; serves every paired session; the forward may reach $($script:FwdTarget)"
      $e['CT_CHANNEL_SERVE'] = '1'; $e['CT_CHANNEL_FORWARD_ALLOW'] = $script:FwdTarget
      $script:DoneMsg = 'the accepting side ran; Ctrl-C stops it.'
    } else {
      Ok 'accepting side; Ctrl-C stops it. Keep this terminal open (stdin must not be closed).'
      $outFile = Join-Path $script:Work 'received.txt'
      $script:DoneMsg = "the accepting side ran; what arrived is in $outFile"
    }
    while ($true) {
      $rc = Invoke-MemberOnce $SideName $e $logFile '' $outFile
      if ($rc -ne 0 -and (Read-SharedText $logFile) -match 'refused' -and $i -lt $tries) {
        $i++; Warn "refused -- retrying in 10 s ($i/$tries)"; Start-Sleep -Seconds 10; continue
      }
      break
    }
    return
  }
  if ($script:Forward) {
    $user = if ($env:CT_QS_SSH_USER) { $env:CT_QS_SSH_USER } else { [Environment]::UserName }
    Ok 'initiating side; after the listener is up, in a second terminal:'
    Write-Host "    ssh -p $($script:LocalPort) -o HostKeyAlias=ct-channel-$(Get-Sha8 $script:Ch) $user@127.0.0.1"
    $e['CT_CHANNEL_FORWARD'] = "127.0.0.1:$($script:LocalPort)=$($script:FwdTarget)"
    while ($true) {
      $rc = Invoke-MemberOnce $SideName $e $logFile '' $null
      if ($rc -ne 0 -and (Read-SharedText $logFile) -match 'refused' -and $i -lt $tries) {
        $i++; Warn "refused -- retrying in 10 s ($i/$tries)"; Start-Sleep -Seconds 10; continue
      }
      break
    }
    $script:DoneMsg = 'the listener ran; Ctrl-C stops it.'
    return
  }
  $msg = Ask 'CT_QS_MESSAGE' 'Test line to send' "hello from $([Environment]::MachineName)"
  while ($true) {
    $rc = Invoke-MemberOnce $SideName $e $logFile ($msg + "`n") $null
    if ($rc -eq 0) { break }
    if ((Read-SharedText $logFile) -match 'refused' -and $i -lt $tries) {
      $i++; Warn "refused -- the operator may not have finished; retrying in 10 s ($i/$tries)"; Start-Sleep -Seconds 10; continue
    }
    Show-LogTail $logFile; Die "the initiating side failed (exit $rc)"
  }
  $script:DoneMsg = "the line was sent. It is a success when the accepting side shows '$msg' (and in its received.txt)."
}

function Invoke-ChannelCommand {
  if ($script:Cmd -eq 'ssh-channel') { $script:Forward = $true }
  if ($script:Forward) { Show-ForwardWarning }
  if ($script:Forward -and -not $EnableForward) {
    if ($Yes) { Die 'the TCP forward is opt-in: add -EnableForward to turn it on without questions' }
    if (-not (Confirm-Step 'Enable the TCP forward anyway?')) { Die 'aborted' }
  }
  Start-ChannelCommon
  switch ($script:RoleName) {
    ''         { Invoke-ChannelSingle }
    'operator' { Invoke-ChannelOperator }
    'member'   { Invoke-ChannelMember }
    default    { Die "-Role $($script:RoleName) does not apply to $($script:Cmd) (use operator|member)" }
  }
}

# =============================================================================================
# tunnel / ssh-tunnel
# =============================================================================================
function Get-EnvFileValue([string]$Name) {
  $f = Join-Path $script:Work '.env'
  if (-not (Test-Path -LiteralPath $f)) { return '' }
  foreach ($line in [IO.File]::ReadAllLines($f)) {
    if ($line -match ('^' + [regex]::Escape($Name) + '=(.*)$')) { return $Matches[1] }
  }
  return ''
}
function Request-BootstrapRedeem {
  if ($script:Bootstrap -cnotmatch '^[A-Za-z0-9._~-]+$') { Die 'the bootstrap token holds characters a token never has -- copy it again from the Install page' }
  try { $resp = Send-Redeem "$($script:Cp)/bootstrap/redeem" $script:Bootstrap }
  catch { Die 'redeeming the token failed -- it may be expired or already used; create a new one on the Install page (a redirect is treated as an error: the token is not sent anywhere else)' }
  $bundle = "$($resp.secret)"
  $script:AgentJoinToken = ''; $script:AgentToken = ''
  if ($bundle -match 'CT_JOIN_TOKEN=([^;"]*)') { $script:AgentJoinToken = $Matches[1] }
  if ($bundle -match 'CT_AGENT_TOKEN=([^;"]*)') { $script:AgentToken = $Matches[1] }
  $script:Bootstrap = ''
  if (-not $script:AgentJoinToken -or -not $script:AgentToken) { Die 'the control plane answered, but the answer holds no tokens' }
  if ($script:AgentJoinToken -cnotmatch $script:ReToken -or $script:AgentToken -cnotmatch $script:ReToken) {
    $script:AgentJoinToken = ''; $script:AgentToken = ''
    Die 'the control plane returned a token with unexpected characters -- nothing was written'
  }
  Ok 'token redeemed'
}
function Write-TunnelEnv([string]$Origin, [string[]]$Extra) {
  $f = Join-Path $script:Work '.env'
  $tmp = Join-Path $script:Work '.env.new'
  $lines = @(
    "CT_AGENT_JOIN_TOKEN=$($script:AgentJoinToken)", "CT_AGENT_TOKEN=$($script:AgentToken)",
    "CT_AGENT_CP_URL=$($script:Cp)", "CT_AGENT_HOSTNAME=$($script:TunnelHost)",
    "CT_AGENT_ORIGIN=$Origin", 'CT_AGENT_ORIGIN_PROTO=tcp')
  foreach ($kv in @($Extra)) {
    if (-not $kv) { continue }
    $val = $kv.Substring($kv.IndexOf('=') + 1)
    if ($val -cnotmatch '^[^\x00-\x1f"'']*$') { Die "the value of $($kv.Substring(0, $kv.IndexOf('='))) holds characters setup.ps1 would not read back -- nothing was written" }
    $lines += $kv
  }
  Write-SecretText $tmp (($lines -join "`n") + "`n")
  if (Test-Path -LiteralPath $f) { Copy-Item -LiteralPath $f -Destination (Join-Path $script:Work '.env.bak') -Force }
  Move-Item -LiteralPath $tmp -Destination $f -Force
}

function Start-DemoOrigin([string]$Origin) {
  $h = $Origin.Substring(0, $Origin.LastIndexOf(':')); $p = [int]$Origin.Substring($Origin.LastIndexOf(':') + 1)
  if (Test-Port $h $p) { Ok "something already answers on $Origin"; return }
  if ($NoDemoOrigin -or $Origin -ne '127.0.0.1:8080') { Warn "nothing listens on $Origin yet -- start the service you want to publish there"; return }
  $py = $null
  foreach ($n in @('python3', 'python')) {
    $c = Get-Command $n -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $c) { continue }
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $null = & $c.Source --version 2>&1; $okv = ($LASTEXITCODE -eq 0) } catch { $okv = $false } finally { $ErrorActionPreference = $prev }
    if ($okv) { $py = $c.Source; break }
  }
  if (-not $py) { Warn "nothing listens on $Origin and Python is missing -- start your service there"; return }
  $site = Join-Path $script:Work 'site'
  New-Item -ItemType Directory -Force -Path $site | Out-Null
  $idx = Join-Path $site 'index.html'
  if (-not (Test-Path -LiteralPath $idx)) { Write-Utf8 $idx "<h1>ct-agent quickstart</h1>`n" }
  $logs = Join-Path $script:Work 'logs'
  $proc = Start-Resident $py @('-m', 'http.server', '8080', '--bind', '127.0.0.1') @{} (Join-Path $logs 'demo-origin.log') (Join-Path $logs 'demo-origin.err.log') $site
  $pf = Join-Path (Join-Path $script:Work 'run') 'demo-origin.pid'
  Write-Utf8 $pf ([string]$proc.Id)
  Start-Sleep -Seconds 1
  Save-PidSig $pf
  Ok "started a throw-away web server on 127.0.0.1:8080 (pid $($proc.Id)); '-Clean' stops it"
}

function Read-TunnelQuestions {
  # CT_AGENT_CP_URL is asked unconditionally, before we know whether we're about to reuse a .env that was
  # written against a DIFFERENT control plane. Remember whether the caller named one, so the reuse branch can
  # tell "caller asked for a different CP" (an error) apart from "nothing was asked for, use what .env has".
  $cpExplicit = [bool]$env:CT_AGENT_CP_URL
  $cp = Ask 'CT_AGENT_CP_URL' 'Control plane' $script:DefaultCp
  $script:Cp = $cp.TrimEnd('/')
  $envFile = Join-Path $script:Work '.env'
  if ((Test-Path -LiteralPath $envFile) -and (Get-EnvFileValue 'CT_AGENT_TOKEN')) {
    Ok ".env found in $($script:Work) -- reusing hostname and tokens"
    $stored = (Get-EnvFileValue 'CT_AGENT_CP_URL').TrimEnd('/')
    if ($stored) {
      if ($cpExplicit -and $script:Cp -ne $stored) { Die "$envFile is for control plane $stored, not $cp. Use -Clean first, or another -Workdir" }
      $script:Cp = $stored
    }
    Assert-CpUrl $script:Cp
    $script:TunnelHost = Get-EnvFileValue 'CT_AGENT_HOSTNAME'
    $script:AgentToken = Get-EnvFileValue 'CT_AGENT_TOKEN'
    $script:AgentJoinToken = Get-EnvFileValue 'CT_AGENT_JOIN_TOKEN'
    $script:Origin = Get-EnvFileValue 'CT_AGENT_ORIGIN'
    Assert-Shape 'CT_AGENT_HOSTNAME in .env' $script:TunnelHost $script:ReHost
    Assert-Shape 'CT_AGENT_ORIGIN in .env' $script:Origin $script:ReOrigin
    Assert-Shape 'CT_AGENT_TOKEN in .env' $script:AgentToken $script:ReToken
    Assert-Shape 'CT_AGENT_JOIN_TOKEN in .env' $script:AgentJoinToken $script:ReToken
    if ($env:CT_AGENT_HOSTNAME -and $env:CT_AGENT_HOSTNAME -ne $script:TunnelHost) {
      Die "$envFile is for $($script:TunnelHost), not $($env:CT_AGENT_HOSTNAME). Use -Clean first, or another -Workdir"
    }
    return
  }
  Assert-CpUrl $script:Cp
  $script:TunnelHost = Ask 'CT_AGENT_HOSTNAME' 'Hostname of the tunnel (as on the Install page)' ''
  Assert-Shape 'CT_AGENT_HOSTNAME' $script:TunnelHost $script:ReHost
  $script:Bootstrap = Ask 'CT_BOOTSTRAP' 'Bootstrap token of the Install page (hidden)' '' -Secret
  $script:Origin = Ask 'CT_AGENT_ORIGIN' 'What to publish (host:port on this machine)' '127.0.0.1:8080'
  Assert-Shape 'CT_AGENT_ORIGIN' $script:Origin $script:ReOrigin
  Set-Stage 'redeem the token' 'create a fresh token on the Install page and re-run (a token works once)'
  Request-BootstrapRedeem
  $env:CT_BOOTSTRAP = $null
  Write-TunnelEnv $script:Origin @()
  Ok ".env written ($envFile, restricted to your account)"
}

function Start-TunnelAgent {
  Set-Stage 'check the machine' 'install Docker Desktop when you use -Docker'
  if ($Docker -and -not (Get-Command docker -ErrorAction SilentlyContinue)) { Die 'docker not found' }
  if (-not $Docker) {
    Warn 'The agent will run directly on this machine; it is meant for a VM, a container or a dedicated host.'
    if (-not (Confirm-Step 'Continue with a direct-host install?')) { Die 'aborted (use -Docker to run it as a container)' }
  }
  Set-Stage 'start the agent' "see $($script:Work)\ct-agent.log and $($script:Work)\logs\setup.log"
  Start-DemoOrigin $script:Origin
  # a re-run (the advertised "run it again after a failure" path) must not leave a prior agent running under
  # the same identity
  Stop-PidFile (Join-Path $script:Work 'ct-agent.pid')
  Start-Sleep -Seconds 1
  $sargs = @('-Yes')
  if ($Docker) { $sargs = @('-Docker') }
  $rc = Invoke-Setup $sargs
  if ($rc -ne 0) { Die 'setup.ps1 failed' }
  $pidFile = Join-Path $script:Work 'ct-agent.pid'
  if (-not $Docker) {
    if (-not (Test-ProcAlive (Read-PidFile $pidFile))) { Die 'the agent is not running after setup' }
    Save-PidSig $pidFile
    Ok "agent running, pid $(Read-PidFile $pidFile)"
  } else {
    # --Clean must know a container was started from this directory
    Write-Utf8 (Join-Path $script:Work '.ct-docker') ''
  }
  if ($script:Tier -match '^(gelb|gruen|gr.n)$') { Ok "tier: $($script:Tier)" }
  else {
    $script:Hint = "the tier is still '$($script:Tier)'; read $($script:Work)\ct-agent.log, then re-run (it resumes)"
    Die 'the tunnel did not reach Gelb'
  }
}

function Test-TunnelUrl {
  Set-Stage 'check the public URL' "the agent is up; check that $($script:Origin) answers locally, then: curl.exe -I https://$($script:TunnelHost)/"
  $code = 0
  for ($i = 1; $i -le 6; $i++) {
    $code = Get-HttpCode "https://$($script:TunnelHost)/" 10
    if ($code -ge 200 -and $code -lt 500) { break }
    Start-Sleep -Seconds 5
  }
  if ($code -ge 200 -and $code -lt 400) { Ok "https://$($script:TunnelHost)/ answered $code" }
  elseif ($code -ge 400 -and $code -lt 500) {
    Warn "https://$($script:TunnelHost)/ answered $code (reachable, but your service said no to /)"
    Ok 'the tunnel carries traffic'
  } else {
    $script:Hint = "the tunnel is registered but the URL did not answer; check DNS for $($script:TunnelHost) and that $($script:Origin) serves plain HTTP at tier Gelb"
    Die "no answer from https://$($script:TunnelHost)/"
  }
  $script:PublicCode = $code
}

function Invoke-TunnelCommand {
  Read-TunnelQuestions
  Start-TunnelAgent
  Test-TunnelUrl
  $script:DoneMsg = "https://$($script:TunnelHost)/ answers ($($script:PublicCode)), tier $($script:Tier). Stop: $PSCommandPath -Clean. Own certificate (Gruen): see 'ssh-tunnel' or the hint printed by setup.ps1."
}

function Invoke-SshTunnelClient {
  Set-Stage 'install the CLI' 'put ct-agent on PATH or let setup.ps1 install it'
  Initialize-Cli
  $hostName = Ask 'CT_AGENT_HOSTNAME' 'Hostname of the tunnel (the ssh host)' ''
  Assert-Shape 'CT_AGENT_HOSTNAME' $hostName $script:ReHost
  $user = Ask 'CT_QS_SSH_USER' 'Your login name on the agent host' ([Environment]::UserName)
  $userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
  $sshDir = Join-Path $userHome '.ssh'
  $kf = $env:CT_QS_OWNER_KEY_FILE
  $local = Join-Path $script:Work 'ssh-owner.key'
  if (-not $kf -and (Test-Path -LiteralPath $local) -and ((Get-Item -LiteralPath $local).Length -gt 0)) { $kf = $local }
  if (-not $kf) { $kf = Ask 'CT_QS_OWNER_KEY_FILE' 'File with the owner key the agent host printed (ssh-owner.key)' '' }
  if (-not (Test-Path -LiteralPath $kf) -or ((Get-Item -LiteralPath $kf).Length -eq 0)) {
    Die "owner key file $kf not found or empty -- copy ssh-owner.key from the agent host's quickstart directory"
  }
  Set-Stage 'write the ssh config' "check that $sshDir is writable"
  New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
  $dest = Join-Path $sshDir "ct-agent-$hostName.owner"
  if ((Test-Path -LiteralPath $dest) -and ([IO.File]::ReadAllText($dest) -ne [IO.File]::ReadAllText($kf)) -and -not $AllowSshKeyOverwrite) {
    if ($Yes) { Die "$dest exists and differs -- add -AllowSshKeyOverwrite to replace it; nothing changed" }
    if (-not (Confirm-Step "$dest exists and differs -- overwrite it?")) { Die 'kept the existing key; nothing changed' }
  }
  Write-SecretText $dest ([IO.File]::ReadAllText($kf))
  $cfgFile = Join-Path $sshDir 'config'
  $cfgLines = @()
  if (Test-Path -LiteralPath $cfgFile) { $cfgLines = @([IO.File]::ReadAllLines($cfgFile)) }
  $onPath = [bool](Get-Command ct-agent -ErrorAction SilentlyContinue)
  if ($cfgLines -contains "Host $hostName") {
    Ok "$cfgFile already has a stanza for $hostName -- left as it is"
  } else {
    $r = Invoke-Cta @('ssh-config', $hostName, '--user', $user, '--owner-key-file', $dest) @{} ''
    if ($r.Code -ne 0) { Die "ct-agent ssh-config failed: $($r.Err)" }
    $stanza = $r.Out.TrimEnd()
    # the stanza calls the CLI by name; make it the absolute path when ct-agent is not on PATH
    if (-not $onPath) { $stanza = $stanza.Replace('ProxyCommand ct-agent ', 'ProxyCommand "' + $script:Cta + '" ') }
    if (-not $AppendSshConfig) {
      if ($Yes) {
        Write-Host $stanza
        $script:DoneMsg = "the stanza above was NOT added to $cfgFile (-Yes does not edit it). Add it yourself or re-run with -AppendSshConfig."
        return
      }
      if (-not (Confirm-Step "Append the stanza for $hostName to $cfgFile?")) { Die "not appended; the stanza is: $stanza" }
    }
    if (-not (Test-Path -LiteralPath $cfgFile)) { Write-Utf8 $cfgFile '' }
    Protect-File $cfgFile
    [IO.File]::AppendAllText($cfgFile, "`n$stanza`n")
    Ok "stanza appended to $cfgFile"
  }
  if (-not $onPath) {
    $script:DoneMsg = "ready, using $($script:Cta) in the ssh config (ct-agent is not on your PATH). Connect with:  ssh $hostName"
    return
  }
  $script:DoneMsg = "ready. Connect with:  ssh $hostName   (you get the shell prompt of the agent host if sshd accepts your login)"
}

function Invoke-SshTunnelCommand {
  if ($script:RoleName -eq 'client') { Invoke-SshTunnelClient; return }
  if ($script:RoleName -ne '' -and $script:RoleName -ne 'host') { Die "-Role $($script:RoleName) does not apply to ssh-tunnel (use host|client)" }
  if ($Docker) { Die 'ssh-tunnel runs the agent directly on the host (it needs the certificate pair and the owner key on disk); drop -Docker' }
  Log 'what tier Gruen needs (checked below, in this order):'
  Write-Host '    - a tunnel at tier Gelb first: its origin must serve plain HTTP while the certificate is issued (a throw-away web server is started for that)'
  Write-Host '    - this machine reaches the control plane over TLS and the hostname resolves to the edge'
  Write-Host '    - sshd (OpenSSH Server) listens on 127.0.0.1:22 of this machine'
  Set-Stage 'check the machine' 'start sshd; then re-run'
  if (Test-Port '127.0.0.1' 22) { Ok 'sshd answers on 127.0.0.1:22' }
  else { Warn 'nothing listens on 127.0.0.1:22 -- the tunnel will come up, ssh will be refused until sshd runs' }
  Read-TunnelQuestions
  Set-Stage 'install the CLI' 'put ct-agent on PATH or let setup.ps1 install it'
  Initialize-Cli
  $work = $script:Work; $logs = Join-Path $work 'logs'
  $agentPid = Join-Path $work 'ct-agent.pid'
  if ((Get-EnvFileValue 'CT_AGENT_ORIGIN_TLS') -eq 'terminate') {
    Ok 'the agent is already configured for ssh (terminate mode) -- resuming'
    if (-not (Test-ProcAlive (Read-PidFile $agentPid))) {
      Set-Stage 'restart the agent' "see $work\ct-agent.log"
      $rc = Invoke-Setup @('-Yes')
      if ($rc -ne 0) { Die 'setup.ps1 failed while restarting the agent' }
      if (Test-ProcAlive (Read-PidFile $agentPid)) { Save-PidSig $agentPid }
    }
  } else {
    if ($script:Origin -ne '127.0.0.1:8080') { Warn "the first phase needs an origin that serves plain HTTP; $($script:Origin) will be replaced by 127.0.0.1:22 afterwards" }
    Start-TunnelAgent
    Set-Stage 'get the certificate (tier Gruen)' "read $logs\certificate.log; at tier Rot/Gelb wait and re-run"
    $cdir = Join-Path $work 'ct-agent-cert'
    $cwait = Get-EnvInt 'CT_QS_CERT_WAIT' 180
    $certPid = Join-Path (Join-Path $work 'run') 'certificate.pid'
    $certDone = { (Test-Path -LiteralPath (Join-Path $cdir 'fullchain.pem')) -and (Test-Path -LiteralPath (Join-Path $cdir 'privkey.pem')) -and ((Get-Item -LiteralPath (Join-Path $cdir 'fullchain.pem')).Length -gt 0) -and ((Get-Item -LiteralPath (Join-Path $cdir 'privkey.pem')).Length -gt 0) }
    if (& $certDone) { Ok "certificate pair already in $cdir" } else {
      if (Test-Ours $certPid) {
        Ok "ct-agent certificate already running, pid $(Read-PidFile $certPid) -- waiting for the pair"
      } else {
        # stop a non-"ours" leftover before starting a fresh one
        Stop-PidFile $certPid
        New-Item -ItemType Directory -Force -Path $cdir | Out-Null
        $cenv = @{ CT_AGENT_CP_URL = $script:Cp; CT_AGENT_TOKEN = $script:AgentToken; CT_AGENT_HOSTNAME = $script:TunnelHost; CT_ACME_CERT_OUT_DIR = $cdir }
        $cp = Start-Resident $script:Cta @('certificate') $cenv (Join-Path $logs 'certificate.log') (Join-Path $logs 'certificate.err.log') $work
        Write-Utf8 $certPid ([string]$cp.Id)
        Start-Sleep -Seconds 1
        Save-PidSig $certPid
      }
      $i = 0
      while (-not (& $certDone)) {
        if (-not (Test-ProcAlive (Read-PidFile $certPid))) { Show-LogTail (Join-Path $logs 'certificate.log'); Show-LogTail (Join-Path $logs 'certificate.err.log'); Die 'ct-agent certificate stopped before it wrote the pair' }
        if ($i -ge $cwait) { Show-LogTail (Join-Path $logs 'certificate.log'); Die "no certificate after ${cwait}s" }
        $i += 2; Start-Sleep -Seconds 2
      }
      Ok "certificate pair written to $cdir (ct-agent certificate keeps running and renews it)"
    }
    Set-Stage 'switch the agent to ssh' "see $work\ct-agent.log (it may hold the owner key: do not share it); the previous .env is in $work\.env.bak"
    Stop-PidFile $agentPid
    Start-Sleep -Seconds 1
    Write-TunnelEnv '127.0.0.1:22' @('CT_AGENT_MODE=browser', 'CT_AGENT_ORIGIN_TLS=terminate', "CT_ACME_CERT_OUT_DIR=$cdir")
    Ok '.env switched to 127.0.0.1:22 / terminate (old one kept as .env.bak)'
    $rc = Invoke-Setup @('-Yes')
    if ($rc -ne 0) { Die 'setup.ps1 failed in the second phase' }
  }
  if (-not (Test-ProcAlive (Read-PidFile $agentPid))) { Die 'the agent is not running' }
  Set-Stage 'owner key' "run in ${work}: `$env:CT_AGENT_STATE_DIR='.\.ct-agent-state'; ct-agent ssh-owner init"
  $r = Invoke-Cta @('ssh-owner', 'init') @{ CT_AGENT_STATE_DIR = (Join-Path $work '.ct-agent-state') } ''
  if ($r.Code -ne 0) { Write-Utf8 (Join-Path $logs 'ssh-owner.log') $r.Err; Show-LogTail (Join-Path $logs 'ssh-owner.log'); Die 'ssh-owner init failed' }
  Write-SecretText (Join-Path $work 'ssh-owner.key.new') $r.Out
  Move-Item -LiteralPath (Join-Path $work 'ssh-owner.key.new') -Destination (Join-Path $work 'ssh-owner.key') -Force
  Ok "owner key saved to $work\ssh-owner.key (restricted to your account; this script does not print it)"
  Warn "the agent also wrote the owner key to $work\ct-agent.log on its first start -- treat that file as secret and do not share it"
  $script:DoneMsg = "the agent host is ready for ssh at $($script:TunnelHost).`n  On the client: copy $work\ssh-owner.key there, then run`n    `$env:CT_AGENT_HOSTNAME='$($script:TunnelHost)'; `$env:CT_QS_OWNER_KEY_FILE='.\ssh-owner.key'; $PSCommandPath ssh-tunnel -Role client`n  and connect with:  ssh $($script:TunnelHost)      (stop the host side with: $PSCommandPath -Clean)"
}

# --- main ----------------------------------------------------------------------------------
function Initialize-Settings {
  $script:Cmd = $Command
  $script:RoleName = if ($Role) { $Role } elseif ($env:CT_QS_ROLE) { $env:CT_QS_ROLE } else { '' }
  $sd = if ($Side) { $Side } elseif ($env:CT_QS_SIDE) { $env:CT_QS_SIDE } else { '' }
  if ($sd) { $env:CT_QS_SIDE = $sd }
  if (-not $Clean -and -not $script:Cmd) { Show-Usage; Die 'a command is required (tunnel, channel, ssh-tunnel or ssh-channel)' }
  if ($script:Cmd -and $script:Cmd -notin @('tunnel', 'channel', 'ssh-tunnel', 'ssh-channel')) { Die "unknown command: $($script:Cmd) (try -Help)" }
  if ($script:RoleName -notin @('', 'operator', 'member', 'host', 'client')) { Die '-Role must be operator|member (channel) or host|client (ssh-tunnel)' }
  if ($sd -notin @('', 'accept', 'initiate')) { Die '-Side must be accept or initiate' }
  $w = if ($Workdir) { $Workdir } elseif ($env:CT_QS_WORKDIR) { $env:CT_QS_WORKDIR } else { './ct-quickstart' }
  if (-not [IO.Path]::IsPathRooted($w)) { $w = Join-Path (Get-Location).ProviderPath $w }
  $script:Work = [IO.Path]::GetFullPath($w)
  $script:InboxSource = if ($Inbox) { $Inbox } elseif ($env:CT_QS_INBOX_FILE) { $env:CT_QS_INBOX_FILE } else { '' }
  if ($Clean) {
    if (-not (Test-Path -LiteralPath $script:Work)) { Die "$($script:Work) does not exist -- nothing to clean" }
  } else {
    $marker = Join-Path $script:Work '.ct-quickstart'
    if ((Test-Path -LiteralPath $script:Work) -and -not (Test-Path -LiteralPath $marker) -and @(Get-ChildItem -LiteralPath $script:Work -Force -ErrorAction SilentlyContinue).Count -gt 0) {
      Die "$($script:Work) exists, is not empty and was not created by this script -- use an empty or new directory (-Workdir DIR)"
    }
    New-Item -ItemType Directory -Force -Path $script:Work | Out-Null
    if (-not (Test-Path -LiteralPath $marker)) { Write-Utf8 $marker '' }
    foreach ($d in @('logs', 'run', 'grants')) { New-Item -ItemType Directory -Force -Path (Join-Path $script:Work $d) | Out-Null }
    $script:InboxFile = Join-Path $script:Work 'inbox.txt'
    if (-not (Test-Path -LiteralPath $script:InboxFile)) { Write-Utf8 $script:InboxFile '' }
  }
  $script:InboxFile = Join-Path $script:Work 'inbox.txt'
  Initialize-LoginEnv
}

function Invoke-Main {
  $script:ExitCode = 0
  try {
    if ($Help) { Show-Usage; return }
    Initialize-Settings
    if ($Clean) { Invoke-Clean }
    else {
      switch ($script:Cmd) {
        'tunnel'      { Invoke-TunnelCommand }
        'channel'     { Invoke-ChannelCommand }
        'ssh-channel' { Invoke-ChannelCommand }
        'ssh-tunnel'  { Invoke-SshTunnelCommand }
      }
    }
    if ($script:DoneMsg) {
      Write-Host ''
      Write-Host "RESULT: OK -- $($script:DoneMsg)" -ForegroundColor Green
    }
  } catch {
    $script:ExitCode = 1
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    Write-Host "RESULT: FAILED at stage '$($script:Stage)'." -ForegroundColor Red
    Write-Host "  Next: $($script:Hint)" -ForegroundColor Red
  } finally {
    Stop-Fg
  }
}

# Guarded so scripts/tests/*.ps1 can dot-source this file to unit-test individual functions without it
# running anything -- the same pattern as setup.ps1.
if ($MyInvocation.InvocationName -ne '.') {
  Invoke-Main
  exit $script:ExitCode
}
