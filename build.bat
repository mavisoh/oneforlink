@echo off
setlocal
cd /d "%~dp0"

rem Requires Go >= 1.25.6 on PATH (see go.mod). No machine-specific paths.
where go >nul 2>nul
if errorlevel 1 (
  echo error: go not found on PATH; install Go ^>= 1.25.6 from https://go.dev/dl/
  exit /b 1
)

rem Resource file (icon + manifest) must live in the main package directory
rem (cmd\oneforlink) to be linked into the exe. Regenerated every build so a
rem changed icon never leaves stale resources behind.
go run github.com/akavel/rsrc@v0.10.2 -manifest build\manifest.xml -ico internal\assets\icons\icon.ico -arch amd64 -o cmd\oneforlink\rsrc_windows_amd64.syso
if errorlevel 1 goto :err

if not exist dist mkdir dist
go build -trimpath -ldflags "-s -w -H windowsgui" -o dist\OneForLink.exe .\cmd\oneforlink
if errorlevel 1 goto :err
echo.
echo Build done: dist\OneForLink.exe
goto :eof
:err
echo Build failed
exit /b 1
