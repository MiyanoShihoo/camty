@echo off
rem Camty launcher (repo root): double-click or run `camty` to start the panel.
rem   camty                 start panel (default 127.0.0.1:47232) and open browser
rem   camty panel --port N  pass args through
rem   camty keys list       any subcommand works
setlocal
set "PYTHONUTF8=1"
cd /d "%~dp0"
if "%~1"=="" (
  start "" /min powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:47232/'"
  python -m camty panel
) else (
  python -m camty %*
)
endlocal
