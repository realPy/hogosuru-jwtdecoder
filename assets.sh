#!/bin/sh
# Copies the page and its fonts next to the wasm in docs/, which is what gets published.
set -e
cd "$(dirname "$0")"
mkdir -p docs/fonts
cp main.html docs/
cp fonts/* docs/fonts/
