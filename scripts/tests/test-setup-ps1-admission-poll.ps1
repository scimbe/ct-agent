#Requires -Version 5
<#
Regression test for scripts/setup.ps1's tier poll (Get-AdmissionStatus), mirror of
scripts/tests/test-setup-sh-admission-poll.sh: the routing token goes in the x-ct-agent-token
header, never in a URL path, and the old token-in-path route is asked only after a 404 on the new
one. Loopback HttpListener, no network.

  pwsh -File scripts/tests/test-setup-ps1-admission-poll.ps1
#>
$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
. (Join-Path $RepoRoot 'scripts' 'setup.ps1')
$script:Fail = $false
function Check($desc, [bool]$cond) {
  if ($cond) { Write-Host "ok: $desc" -ForegroundColor Green } else { Write-Host "FAIL: $desc" -ForegroundColor Red; $script:Fail = $true }
}

# Serve exactly $Requests requests on a free loopback port from a runspace; $Mode picks the new route's answer.
function Start-Server([string]$Mode, [int]$Requests) {
  $port = (New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0))
  $port.Start(); $p = $port.LocalEndpoint.Port; $port.Stop()
  $log = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
  $l = New-Object System.Net.HttpListener
  $l.Prefixes.Add("http://127.0.0.1:$p/"); $l.Start()
  $ps = [powershell]::Create()
  [void]$ps.AddScript({
    param($l, $Mode, $Requests, $log)
    for ($i = 0; $i -lt $Requests; $i++) {
      $ctx = $l.GetContext()
      $path = $ctx.Request.Url.AbsolutePath
      $tok = $ctx.Request.Headers['x-ct-agent-token']; if (-not $tok) { $tok = '-' }
      $log.Enqueue("$path header=$tok")
      $legacy = ($path.Split('/').Count -ge 5)
      if ($legacy -or $Mode -eq 'ok') { $code = 200; $body = '{"status":"gelb"}' }
      elseif ($Mode -eq 'missing') { $code = 404; $body = '{}' }
      else { $code = 500; $body = '{}' }
      $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
      $ctx.Response.StatusCode = $code; $ctx.Response.ContentType = 'application/json'
      $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); $ctx.Response.Close()
    }
  }).AddArgument($l).AddArgument($Mode).AddArgument($Requests).AddArgument($log)
  $h = $ps.BeginInvoke()
  return @{ Port = $p; Log = $log; Listener = $l; Ps = $ps; Handle = $h }
}
function Stop-Server($s) { $s.Listener.Stop(); $s.Ps.Dispose() }

$env:CT_AGENT_HOSTNAME = 'h.example'; $env:CT_AGENT_TOKEN = 'sekrit-token-123'

$s = Start-Server 'ok' 1
$env:CT_AGENT_CP_URL = "http://127.0.0.1:$($s.Port)"
$r = Get-AdmissionStatus
Check 'new route answers: status read' ($r.status -eq 'gelb')
$lines = @($s.Log.ToArray())
Check 'new route: token in the header' ($lines -contains '/agent/acme-admission/h.example header=sekrit-token-123')
Check 'new route: token never in a path' (-not ($lines | Where-Object { $_ -match '^/\S*sekrit-token-123' }))
Stop-Server $s

$s = Start-Server 'missing' 2
$env:CT_AGENT_CP_URL = "http://127.0.0.1:$($s.Port)"
$r = Get-AdmissionStatus 3>$null
Check '404 on the new route: falls back and reads the status' ($r.status -eq 'gelb')
Check 'fallback: the legacy route was asked' (@($s.Log.ToArray()) -contains '/agent/acme-admission/sekrit-token-123/h.example header=-')
Stop-Server $s

$s = Start-Server 'broken' 2
$env:CT_AGENT_CP_URL = "http://127.0.0.1:$($s.Port)"
$threw = $false
try { Get-AdmissionStatus | Out-Null } catch { $threw = $true }
Check '500 on the new route: the poll fails' $threw
Check '500: the token never reached a URL path' (-not (@($s.Log.ToArray()) | Where-Object { $_ -match 'sekrit-token-123/' }))
Stop-Server $s

if ($script:Fail) { exit 1 }
Write-Host 'all admission-poll checks passed'
