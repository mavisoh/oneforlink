#!/bin/sh
# Build OneForLink.exe on Windows (Git Bash / MSYS2) or cross-compile.
# Requires Go >= 1.25.6 on PATH (see go.mod). No machine-specific paths.
set -e
cd "$(dirname "$0")/.."

if ! command -v go >/dev/null 2>&1; then
  echo "error: go not found on PATH; install Go >= 1.25.6 from https://go.dev/dl/" >&2
  exit 1
fi

# Resource file (icon + manifest) must live in the main package directory
# (cmd/oneforlink) to be linked into the exe.
GOOS=windows GOARCH=amd64 go run github.com/akavel/rsrc@v0.10.2 \
  -manifest build/manifest.xml -ico internal/assets/icons/icon.ico \
  -arch amd64 -o cmd/oneforlink/rsrc_windows_amd64.syso
mkdir -p dist
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -H windowsgui" -o dist/OneForLink.exe ./cmd/oneforlink
ls -la dist/OneForLink.exe
