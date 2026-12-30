#Requires -Version 5
<#
Regression test for scripts/quickstart.ps1 -- the Windows counterpart of
scripts/tests/test-quickstart-sh.sh. No real agent, no real control plane, no login:

 - the script parses (Windows PowerShell 5.1 and PowerShell 7 share one grammar here);
 - -Help and the argument checks (no command, unknown command, bad -Role, -Clean without a workdir);
 - the helpers that build command lines and validate values (dot-sourced; defines functions only);
 - `channel -Yes` on one machine, end to end, against a stub `ct-agent` on PATH and a small local HTTP
   server that plays the control plane (/network-info, /pki/ca, POST .../members): the test line
   reaches member A, both members are added with the bearer token in a header (never in an argument),
   keys and grants are reused on a second run, and -Clean removes the working directory;
 - `ssh-channel -Yes` does not turn the forward on without -EnableForward;
 - `ssh-tunnel -Role client` copies the owner key and appends the stanza only with -AppendSshConfig.

The stubs are POSIX shell scripts and the control plane is python3, so the functional part is
skipped on Windows hosts (the parse check and the argument checks still run there).

  pwsh -File scripts/tests/test-quickstart-ps1.ps1
#>

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path (Join-Path $PSScriptRoot '..') '..')).Path
$QS = Join-Path (Join-Path $RepoRoot 'scripts') 'quickstart.ps1'
$script:Fail = $false
$onWindows = ($env:OS -eq 'Windows_NT')
$me = (Get-Process -Id $PID).Path

function Check([string]$desc, [bool]$cond, [string]$detail = '') {
  if ($cond) { Write-Host "ok: $desc" -ForegroundColor Green }
  else { Write-Host "FAIL: $desc $detail" -ForegroundColor Red; $script:Fail = $true }
}

# Runs the script in a child PowerShell; returns exit code and all output.
function Invoke-QS([string[]]$QsArgs, [hashtable]$EnvVars) {
  $saved = @{}
  foreach ($k in $EnvVars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, [string]$EnvVars[$k]) }
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $out = & $me -NoProfile -NonInteractive -File $QS @QsArgs 2>&1 | Out-String
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out }
  } finally {
    $ErrorActionPreference = $prevEap
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
  }
}

# --- 1. the script parses -------------------------------------------------------------------
$tokens = $null; $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($QS, [ref]$tokens, [ref]$errors)
Check 'quickstart.ps1 parses without errors' ($errors.Count -eq 0) (($errors | ForEach-Object { $_.Message }) -join '; ')
$nonAscii = [regex]::IsMatch([IO.File]::ReadAllText($QS), '[^\x00-\x7F]')
Check 'quickstart.ps1 is pure ASCII (Windows PowerShell 5.1 reads a BOM-less file as ANSI)' (-not $nonAscii)

# --- 2. help and argument checks ---------------------------------------------------------------
$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmpRoot | Out-Null
$wdBad = Join-Path $tmpRoot 'does-not-exist'

$r = Invoke-QS @('-Help') @{}
Check '-Help exits 0' ($r.Code -eq 0) "(exit $($r.Code))"
Check '-Help lists the four paths' (($r.Out -match 'quickstart.ps1 tunnel') -and ($r.Out -match 'ssh-channel') -and ($r.Out -match 'CT_QS_WORKDIR'))

$r = Invoke-QS @() @{ CT_QS_WORKDIR = $wdBad }
Check 'no command exits 1' ($r.Code -eq 1) "(exit $($r.Code))"
$r = Invoke-QS @('frobnicate') @{ CT_QS_WORKDIR = $wdBad }
Check 'an unknown command exits 1' ($r.Code -eq 1)
Check 'an unknown command is named' ($r.Out -match 'unknown command: frobnicate')
$r = Invoke-QS @('channel', '-Role', 'wizard') @{ CT_QS_WORKDIR = $wdBad }
Check 'a bad -Role exits 1' ($r.Code -eq 1)
Check 'a bad -Role is explained' ($r.Out -match '-Role must be')
$r = Invoke-QS @('channel', '-Side', 'left') @{ CT_QS_WORKDIR = $wdBad }
Check 'a bad -Side exits 1' ($r.Code -eq 1)
$r = Invoke-QS @('-Clean') @{ CT_QS_WORKDIR = $wdBad }
Check '-Clean without a workdir exits 1' ($r.Code -eq 1)
Check '-Clean says there is nothing to clean' ($r.Out -match 'nothing to clean')
Check 'a failed run reports RESULT: FAILED and a next step' (($r.Out -match 'RESULT: FAILED') -and ($r.Out -match 'Next:'))
Check 'a bad argument created no working directory' (-not (Test-Path -LiteralPath $wdBad))

# a directory that is not ours is refused
$foreign = Join-Path $tmpRoot 'foreign'
New-Item -ItemType Directory -Path $foreign | Out-Null
Set-Content -Path (Join-Path $foreign 'precious.txt') -Value 'x'
$r = Invoke-QS @('channel', '-Yes') @{ CT_QS_WORKDIR = $foreign }
Check 'a non-empty foreign workdir is refused' (($r.Code -eq 1) -and ($r.Out -match 'was not created by this script'))
Check 'the foreign directory is untouched' (Test-Path -LiteralPath (Join-Path $foreign 'precious.txt'))

# --- 3. the helpers (dot-sourced: functions only) ----------------------------------------------
. $QS
Check 'Quote-Arg leaves a plain word alone' ((Quote-Arg 'channel') -eq 'channel')
Check 'Quote-Arg quotes an argument with a space' ((Quote-Arg 'a b') -eq '"a b"')
Check 'Quote-Arg quotes an empty argument' ((Quote-Arg '') -eq '""')
Check 'Quote-Arg escapes an embedded quote' ((Quote-Arg 'a"b') -eq '"a\"b"')
Check 'Quote-Arg doubles a trailing backslash inside quotes' ((Quote-Arg 'a b\') -eq '"a b\\"')
Check 'Join-Args joins quoted arguments' ((Join-Args @('x', 'y z')) -eq 'x "y z"')
Check 'Test-Hex accepts lowercase hex' (Test-Hex 'deadbeef01')
Check 'Test-Hex refuses uppercase, empty and other text' ((-not (Test-Hex 'DEADBEEF')) -and (-not (Test-Hex '')) -and (-not (Test-Hex 'xyz')))
Check 'Get-HostOf strips scheme, port and path' ((Get-HostOf 'https://cp.example.org:8443/x') -eq 'cp.example.org')
$shapeRefused = $false
try { Assert-Shape 'X' "bad`nvalue" $script:ReToken } catch { $shapeRefused = $true }
Check 'Assert-Shape refuses a token with a line break' $shapeRefused
$shapeOk = $true
try { Assert-Shape 'X' 'abc.DEF-123_~+/=' $script:ReToken } catch { $shapeOk = $false }
Check 'Assert-Shape accepts a normal token' $shapeOk
Check 'Test-LocalHttp: loopback http is local, other hosts are not' ((Test-LocalHttp 'http://127.0.0.1:8080') -and (-not (Test-LocalHttp 'http://cp.example.org')))
$script:Work = Join-Path $tmpRoot 'unit'
New-Item -ItemType Directory -Path $script:Work | Out-Null
$script:InboxFile = Join-Path $script:Work 'inbox.txt'
Write-Utf8 $script:InboxFile ''
$hex64 = ('ab' * 32)
$null = Add-InboxLine "noise ctq1 operator pubkey $hex64 trailing"
$null = Add-InboxLine "ctq1 operator pubkey $hex64"
Check 'Add-InboxLine stores a block line once, even pasted twice' ((@([IO.File]::ReadAllLines($script:InboxFile)).Count) -eq 1)
Check 'Get-InboxValue reads it back' ((Get-InboxValue 'operator' 'pubkey') -eq $hex64)
$null = Add-InboxLine 'ctq1 accept holder abcd'
Check 'Add-InboxLine ignores a value of the wrong length' (-not (Get-InboxValue 'accept' 'holder'))
Check 'Get-InboxMissing names what is still missing' ((Get-InboxMissing @('operator:pubkey', 'accept:holder')) -eq 'accept:holder')
Remove-Item -Recurse -Force $script:Work

if ($onWindows -or -not (Get-Command python3 -ErrorAction SilentlyContinue) -or -not (Get-Command bash -ErrorAction SilentlyContinue)) {
  Write-Host 'SKIP: the stubbed end-to-end runs need bash and python3 on a POSIX host' -ForegroundColor Yellow
  Remove-Item -Recurse -Force $tmpRoot -ErrorAction SilentlyContinue
  if ($script:Fail) { Write-Host 'FAIL: quickstart.ps1' -ForegroundColor Red; exit 1 }
  Write-Host 'PASS: quickstart.ps1 (parse, arguments, helpers)' -ForegroundColor Green
  exit 0
}

# --- 4. stubs: ct-agent on PATH and a control plane on loopback ----------------------------------
$bin = Join-Path $tmpRoot 'bin'
New-Item -ItemType Directory -Path $bin | Out-Null
$stubLog = Join-Path $tmpRoot 'stub.log'
$bus = Join-Path $tmpRoot 'bus'
$authLog = Join-Path $tmpRoot 'auth.log'
$homeDir = Join-Path $tmpRoot 'home'
New-Item -ItemType Directory -Path $homeDir | Out-Null
$secretToken = 'TESTBEARER-s3cr3t-value'

$ctaStub = @'
#!/usr/bin/env bash
echo "ct-agent $*" >> "$STUB_LOG"
rnd() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
hash() { { shasum -a 256 2>/dev/null || sha256sum; } | cut -c1-64; }
case "$1 ${2:-}" in
  "channel operator-init")
    echo "# operator"; echo "#   operator_pubkey = $(rnd 32)"; echo "export CT_CHANNEL_OPERATOR_KEY=$(rnd 32)" ;;
  "channel init")
    echo "export CT_CHANNEL_HOLDER_PUBKEY=$(rnd 32)"; echo "export CT_CHANNEL_NOISE_PUBKEY=$(rnd 32)"
    echo "export CT_CHANNEL_HOLDER_KEY=$(rnd 32)"; echo "export CT_CHANNEL_NOISE_KEY=$(rnd 32)" ;;
  "channel member-material")
    ch="$(printf '%s\n%s\n' "$CT_CHANNEL_HOLDER_PUBKEY" "$CT_CHANNEL_BRIDGE_HOLDER" | sort | hash)"
    echo "holder_pubkey     = $CT_CHANNEL_HOLDER_PUBKEY"; echo "noise_pubkey      = $CT_CHANNEL_NOISE_PUBKEY"
    echo "channel_id        = $ch"; echo "noise_attestation = $(rnd 64)" ;;
  "channel grant")    echo "$(rnd 40)" ;;
  "channel register") echo "register id=${CT_CHANNEL_ID:-} cp=${CT_AGENT_CP_URL:-}" >> "$STUB_LOG"; echo "registered" >&2 ;;
  "channel ")
    echo "run role=${CT_CHANNEL_ROLE:-} opk=${CT_CHANNEL_OPERATOR_PUBKEY:-} front=${CT_CHANNEL_FRONT_DOOR:-}" >> "$STUB_LOG"
    case "${CT_CHANNEL_ROLE:-}" in
      accept)
        i=0; while [ ! -s "$STUB_BUS" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
        cat "$STUB_BUS"; exec sleep 60 ;;
      initiate) cat > "$STUB_BUS" ;;
    esac ;;
  "ssh-config "*) echo "# ct-agent ssh"; echo "Host $2"; echo "  ProxyCommand ct-agent ssh $2 --owner-key-file k"; echo "  User tester" ;;
  *) echo "stub ct-agent: unexpected: $*" >&2; exit 2 ;;
esac
'@
$ctaPath = Join-Path $bin 'ct-agent'
[IO.File]::WriteAllText($ctaPath, ($ctaStub -replace "`r`n", "`n"))
& chmod +x $ctaPath

$serverPy = @'
import http.server, sys
auth_log, port_file = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/network-info":
            self._send(200, b'{"channel_broker_port": 7001, "channel_relay_port": 7002, "channel_relay_gate_port": 443}')
        elif self.path == "/pki/ca":
            self._send(200, bytes([1, 2, 3, 255]), "application/octet-stream")
        else:
            self._send(404)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); self.rfile.read(n)
        if self.path.startswith("/me/channels/") and self.path.endswith("/members"):
            with open(auth_log, "a") as f: f.write((self.headers.get("Authorization") or "") + "\n")
            self._send(201, b"{}")
        else:
            self._send(404)
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(s.server_address[1]))
s.serve_forever()
'@
$serverFile = Join-Path $tmpRoot 'cp.py'
[IO.File]::WriteAllText($serverFile, $serverPy)
$portFile = Join-Path $tmpRoot 'port'
$srvOut = Join-Path $tmpRoot 'cp.out'; $srvErr = Join-Path $tmpRoot 'cp.err'
$srv = Start-Process -FilePath (Get-Command python3).Source -ArgumentList @($serverFile, $authLog, $portFile) -PassThru -RedirectStandardOutput $srvOut -RedirectStandardError $srvErr
$deadline = (Get-Date).AddSeconds(15)
while (-not (Test-Path -LiteralPath $portFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
$port = if (Test-Path -LiteralPath $portFile) { ([IO.File]::ReadAllText($portFile)).Trim() } else { '' }
Check 'the stub control plane is up' ([bool]$port)

try {
  $baseEnv = @{
    PATH = "$bin$([IO.Path]::PathSeparator)$($env:PATH)"; HOME = $homeDir; STUB_LOG = $stubLog; STUB_BUS = $bus
    CT_AGENT_CP_URL = "http://127.0.0.1:$port"; CT_OIDC_TOKEN = $secretToken
    CT_QS_A_HEAD_START = '1'; CT_QS_WAIT = '30'
    CT_QS_SETUP_PS1 = (Join-Path $tmpRoot 'no-setup-needed.ps1')
  }

  # --- 4a. channel on one machine ------------------------------------------------------------------
  $w1 = Join-Path $tmpRoot 'w1'
  $e1 = $baseEnv.Clone(); $e1['CT_QS_WORKDIR'] = $w1
  $r = Invoke-QS @('channel', '-Yes') $e1
  if ($r.Code -ne 0) { Write-Host $r.Out }
  Check 'channel -Yes exits 0' ($r.Code -eq 0) "(exit $($r.Code))"
  Check 'channel reports RESULT: OK' ($r.Out -match 'RESULT: OK')
  $recvText = if (Test-Path -LiteralPath (Join-Path $w1 'received.txt')) { [IO.File]::ReadAllText((Join-Path $w1 'received.txt')) } else { '' }
  Check 'the test line reached member A' ($recvText -match 'hello from B')
  $authLines = if (Test-Path -LiteralPath $authLog) { @([IO.File]::ReadAllLines($authLog)) } else { @() }
  Check 'both members were added, with the bearer token in a header' (($authLines.Count -eq 2) -and ($authLines[0] -eq "Bearer $secretToken"))
  $stubText = [IO.File]::ReadAllText($stubLog)
  Check 'the bearer token is in no command line' (-not $stubText.Contains($secretToken))
  Check 'the bearer token is not in the output' (-not $r.Out.Contains($secretToken))
  Check 'the channel was registered at the configured control plane' ($stubText -match "register id=[0-9a-f]+ cp=http://127.0.0.1:$port")
  Check 'both members ran with the operator key to check grants against' (($stubText -split "`n" | Where-Object { $_ -match '^run role=(accept|initiate) opk=[0-9a-f]{64} ' }).Count -eq 2)
  Check 'the edge values came from /network-info' ($stubText -match 'front=127\.0\.0\.1:443')
  Check 'login was found, no sign-in was started' (-not ($stubText -match '(?m)^ct-agent login'))
  foreach ($f in @('operator.env', 'accept\member.env', 'initiate\member.env', 'grants\accept.grant')) {
    $full = Join-Path $w1 $f
    $mode = (& stat -c %a $full 2>$null)
    if (-not $mode) { $mode = (& stat -f %Lp $full) }
    Check "secret file restricted to the owner: $f" ("$mode" -eq '600') "(mode $mode)"
  }

  # --- 4b. a second run reuses keys and grants -------------------------------------------------
  $opInits = @([regex]::Matches($stubText, 'channel operator-init')).Count
  $grants = @([regex]::Matches($stubText, 'channel grant')).Count
  Remove-Item -LiteralPath $bus -Force -ErrorAction SilentlyContinue
  $r = Invoke-QS @('channel', '-Yes') $e1
  if ($r.Code -ne 0) { Write-Host $r.Out }
  $stubText2 = [IO.File]::ReadAllText($stubLog)
  Check 'the second run exits 0' ($r.Code -eq 0)
  Check 'the second run says it reuses the operator key' ($r.Out -match 'reusing it')
  Check 'the second run minted no new operator key' (@([regex]::Matches($stubText2, 'channel operator-init')).Count -eq $opInits)
  Check 'the second run signed no new grants' (@([regex]::Matches($stubText2, 'channel grant')).Count -eq $grants)
  Check 'the second run says the grants are still valid' ($r.Out -match 'still valid')

  # --- 4c. -Clean ---------------------------------------------------------------------------------
  $r = Invoke-QS @('-Clean', '-Yes') $e1
  Check '-Clean exits 0' ($r.Code -eq 0) "(exit $($r.Code))"
  Check '-Clean removed the working directory' (-not (Test-Path -LiteralPath $w1))
  Check '-Clean left the login alone' ($r.Out -match 'Not touched')

  # --- 4d. ssh-channel needs its own switch ----------------------------------------------------
  $w2 = Join-Path $tmpRoot 'w2'
  $e2 = $baseEnv.Clone(); $e2['CT_QS_WORKDIR'] = $w2; $e2['CT_QS_SSH_USER'] = 'tester'
  $runsBefore = @([regex]::Matches([IO.File]::ReadAllText($stubLog), '(?m)^run role=')).Count
  $r = Invoke-QS @('ssh-channel', '-Yes') $e2
  Check 'ssh-channel -Yes alone does not turn the forward on' ($r.Code -ne 0)
  Check 'the refusal names -EnableForward' ($r.Out -match '-EnableForward')
  Check 'the forward warning was shown' ($r.Out -match 'opt-in and off by default')
  $runsAfter = @([regex]::Matches([IO.File]::ReadAllText($stubLog), '(?m)^run role=')).Count
  Check 'no member was started without the switch' ($runsAfter -eq $runsBefore)

  # --- 4e. ssh-tunnel client --------------------------------------------------------------------
  $w3 = Join-Path $tmpRoot 'w3'
  $keyFile = Join-Path $tmpRoot 'owner.key'
  [IO.File]::WriteAllText($keyFile, "ownerkey-test-value`n")
  $e3 = $baseEnv.Clone()
  $e3['CT_QS_WORKDIR'] = $w3; $e3['CT_AGENT_HOSTNAME'] = 'ssh.example.org'; $e3['CT_QS_OWNER_KEY_FILE'] = $keyFile; $e3['CT_QS_SSH_USER'] = 'tester'
  $r = Invoke-QS @('ssh-tunnel', '-Role', 'client', '-Yes') $e3
  Check 'ssh-tunnel client -Yes exits 0' ($r.Code -eq 0) "(exit $($r.Code))"
  Check 'the stanza was printed, not appended, without -AppendSshConfig' (($r.Out -match 'Host ssh.example.org') -and ($r.Out -match 'NOT added') -and -not (Test-Path -LiteralPath (Join-Path (Join-Path $homeDir '.ssh') 'config')))
  Check 'the owner key was copied next to the ssh config' (Test-Path -LiteralPath (Join-Path (Join-Path $homeDir '.ssh') 'ct-agent-ssh.example.org.owner'))
  $r = Invoke-QS @('ssh-tunnel', '-Role', 'client', '-Yes', '-AppendSshConfig') $e3
  Check 'ssh-tunnel client -AppendSshConfig exits 0' ($r.Code -eq 0) "(exit $($r.Code))"
  $cfgPath = Join-Path (Join-Path $homeDir '.ssh') 'config'
  Check 'the stanza was appended' ((Test-Path -LiteralPath $cfgPath) -and ([IO.File]::ReadAllText($cfgPath) -match 'Host ssh.example.org'))
  $r = Invoke-QS @('ssh-tunnel', '-Role', 'client', '-Yes', '-AppendSshConfig') $e3
  $cfgCount = @([regex]::Matches([IO.File]::ReadAllText($cfgPath), '(?m)^Host ssh\.example\.org$')).Count
  Check 'a second run does not append the stanza again' (($r.Code -eq 0) -and ($cfgCount -eq 1))
  [IO.File]::WriteAllText($keyFile, "a-different-owner-key`n")
  $r = Invoke-QS @('ssh-tunnel', '-Role', 'client', '-Yes') $e3
  Check 'a different owner key is not overwritten under -Yes' (($r.Code -ne 0) -and ($r.Out -match '-AllowSshKeyOverwrite'))
} finally {
  if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -ErrorAction SilentlyContinue }
  # the stub accept side ends itself (sleep 60) or was killed by the script; nothing is killed by name here
  Remove-Item -Recurse -Force $tmpRoot -ErrorAction SilentlyContinue
}

if ($script:Fail) {
  Write-Host 'FAIL: quickstart.ps1 regressed' -ForegroundColor Red
  exit 1
}
Write-Host 'PASS: quickstart.ps1' -ForegroundColor Green
exit 0
