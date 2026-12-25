# Camty global launcher installer (Windows)
#   1) writes %USERPROFILE%\bin\camty.cmd pointing at this repository
#   2) adds %USERPROFILE%\bin to the user PATH (if missing) and broadcasts the change
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\install_camty_launcher.ps1
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$binDir = Join-Path $env:USERPROFILE 'bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$cmdPath = Join-Path $binDir 'camty.cmd'

$template = @'
@echo off
rem Global camty launcher: run `camty` from any directory.
setlocal
set "PYTHONUTF8=1"
set "CAMTY_HOME=__REPO__"
cd /d "%CAMTY_HOME%"
if "%~1"=="" (
  start "" /min powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:47232/'"
  python -m camty panel
) else (
  python -m camty %*
)
endlocal
'@
$content = $template.Replace('__REPO__', $repo)
Set-Content -Path $cmdPath -Value $content -Encoding ASCII
Write-Host "launcher written: $cmdPath"

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @($userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
if ($parts -notcontains $binDir) {
  [Environment]::SetEnvironmentVariable('Path', (($parts + $binDir) -join ';'), 'User')
  Write-Host "added to user PATH: $binDir"
} else {
  Write-Host "already in user PATH: $binDir"
}

Add-Type -Namespace Camty -Name Native -MemberDefinition '[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
$result = [UIntPtr]::Zero
[Camty.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result) | Out-Null
Write-Host "done - open a new cmd window and run: camty"
