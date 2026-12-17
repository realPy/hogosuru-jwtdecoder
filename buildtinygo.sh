#!/bin/bash
# Uses tinygo if it is installed (or given by TINYGO), and docker otherwise.
set -e
cd "$(dirname "$0")"

go generate .
./assets.sh

if tinygo=$(command -v "${TINYGO:-tinygo}"); then
    "$tinygo" build -no-debug -target wasm -o docs/jwtdecode.wasm .
    cp "$("$tinygo" env TINYGOROOT)/targets/wasm_exec.js" docs/
    exit
fi

docker run --rm -v "$PWD:/go/src/jwtdecode" tinygo/tinygo /go/src/jwtdecode/tinygobuilder.sh
