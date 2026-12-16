#!/bin/bash

WASM_HEADLESS=off GOOS=js GOARCH=wasm  go build -ldflags="-s -w" -o docs/jwtdecode.wasm
./assets.sh

# Go 1.24 moved wasm_exec.js from misc/ to lib/
GOROOT=$(go env GOROOT)
cp "$GOROOT/lib/wasm/wasm_exec.js" docs/ 2>/dev/null || cp "$GOROOT/misc/wasm/wasm_exec.js" docs/
