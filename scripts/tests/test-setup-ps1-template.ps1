#Requires -Version 5
<#
Regression test for scripts/setup.ps1's template unpacking (Expand-TemplateZip): the zip comes from
the control plane, so it is untrusted. Hostile entries (`..`, absolute path, drive path, symlink)
refuse the whole archive and write nothing; a file the user already has is kept, not overwritten.
Mirror of scripts/tests/test-setup-sh-template.sh. Dot-sources setup.ps1 (functions only).

  pwsh -File scripts/tests/test-setup-ps1-template.ps1
#>
$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
. (Join-Path $RepoRoot 'scripts' 'setup.ps1')
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script:Fail = $false
function Check($desc, [bool]$cond) {
  if ($cond) { Write-Host "ok: $desc" -ForegroundColor Green } else { Write-Host "FAIL: $desc" -ForegroundColor Red; $script:Fail = $true }
}

$T = Join-Path ([System.IO.Path]::GetTempPath()) ("ct-tpl-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $T | Out-Null

function New-Zip([string]$Path, [string]$Kind) {
  $fs = [System.IO.File]::Open($Path, 'Create')
  $z = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
  function Add($name, $text, $attr) {
    $e = $z.CreateEntry($name)
    if ($attr) { $e.ExternalAttributes = $attr }
    $w = New-Object System.IO.StreamWriter($e.Open()); $w.Write($text); $w.Dispose()
  }
  Add 'hello/index.html' "template page`n" $null
  Add 'hello/README' "template readme`n" $null
  switch ($Kind) {
    'dotdot'   { Add '../escaped.txt' "evil`n" $null }
    'absolute' { Add '/tmp/ct-template-absolute-escape' "evil`n" $null }
    'drive'    { Add 'C:/Windows/escaped.txt' "evil`n" $null }
    'backslash' { Add 'hello\..\..\escaped.txt' "evil`n" $null }
    'symlink'  { Add 'hello/link' '/etc/passwd' ([int](0xA1FF -shl 16)) }
  }
  $z.Dispose(); $fs.Dispose()
}

# a clean archive is installed
$d = Join-Path $T 'clean'; New-Item -ItemType Directory $d | Out-Null
New-Zip (Join-Path $d 'a.zip') 'clean'
Expand-TemplateZip -Zip (Join-Path $d 'a.zip') -Destination (Join-Path $d 'template')
Check 'clean: files unpacked' ((Get-Content (Join-Path $d 'template/hello/index.html') -Raw).Trim() -eq 'template page')

# hostile archives refuse everything and write nothing
foreach ($kind in 'dotdot', 'absolute', 'drive', 'backslash', 'symlink') {
  $d = Join-Path $T $kind; New-Item -ItemType Directory $d | Out-Null
  New-Zip (Join-Path $d 'a.zip') $kind
  $threw = $false
  try { Expand-TemplateZip -Zip (Join-Path $d 'a.zip') -Destination (Join-Path $d 'template') } catch { $threw = $true }
  Check "${kind}: refused" $threw
  Check "${kind}: nothing installed" (-not (Test-Path (Join-Path $d 'template/hello/index.html')))
  Check "${kind}: nothing escaped" ((-not (Test-Path (Join-Path $T 'escaped.txt'))) -and (-not (Test-Path (Join-Path $d 'escaped.txt'))) -and (-not (Test-Path '/tmp/ct-template-absolute-escape')))
}

# the user's own file is kept
$d = Join-Path $T 'keep'; New-Item -ItemType Directory -Force (Join-Path $d 'template/hello') | Out-Null
Set-Content -NoNewline -Path (Join-Path $d 'template/hello/index.html') -Value 'my edited page'
New-Zip (Join-Path $d 'a.zip') 'clean'
Expand-TemplateZip -Zip (Join-Path $d 'a.zip') -Destination (Join-Path $d 'template') 3>$null
Check 'keep: the user file is untouched' ((Get-Content (Join-Path $d 'template/hello/index.html') -Raw) -eq 'my edited page')
Check 'keep: the missing file is still added' ((Get-Content (Join-Path $d 'template/hello/README') -Raw).Trim() -eq 'template readme')

Remove-Item -Recurse -Force $T
if ($script:Fail) { exit 1 }
Write-Host 'all template checks passed'
