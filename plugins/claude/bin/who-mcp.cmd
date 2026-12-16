@echo off
setlocal EnableDelayedExpansion
if not defined WHO_HARNESS set "WHO_HARNESS=claude-code"
set "BIN_DIR=%~dp0"
set "SCRIPT=%BIN_DIR%who-mcp.mjs"
set "CONFIG=%BIN_DIR%..\bunfig.toml"
where bun >nul 2>&1
if !ERRORLEVEL!==0 (
  bun --no-env-file "--config=%CONFIG%" "%SCRIPT%" %*
  exit /b !ERRORLEVEL!
)
if exist "%USERPROFILE%\.bun\bin\bun.exe" (
  "%USERPROFILE%\.bun\bin\bun.exe" --no-env-file "--config=%CONFIG%" "%SCRIPT%" %*
  exit /b !ERRORLEVEL!
)
where node >nul 2>&1
if !ERRORLEVEL!==0 (
  node "%SCRIPT%" %*
  exit /b !ERRORLEVEL!
)
echo who-mcp needs Bun (https://bun.sh) or Node.js 20+. 1>&2
exit /b 127
