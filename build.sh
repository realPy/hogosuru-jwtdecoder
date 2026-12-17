#!/bin/bash
set -e
cd "$(dirname "$0")"

go generate .
GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o docs/jwtdecode.wasm
./assets.sh
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" docs/
