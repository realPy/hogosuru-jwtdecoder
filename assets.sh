#!/bin/sh
# Copies the page, its fonts and the JavaScript side of hogosuru next to the wasm
# in docs/, which is what gets published.
set -e
cd "$(dirname "$0")"
mkdir -p docs/fonts
cp main.html docs/
cp fonts/* docs/fonts/
# install, as the files of the module cache are read-only.
install -m 644 "$(go list -m -f '{{.Dir}}' github.com/realPy/hogosuru/v2)/glue/hogosuru.js" docs/
