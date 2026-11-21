#!/usr/bin/env bash
# Run the Python and Go differential tests against the checked-in fixtures.
# Needs: python+pytest; Go >= 1.21 on PATH (optional); DT_GEN_BIN for the live Go oracle.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
python -m pytest test_python_vs_rust.py -q -p no:cacheprovider --rootdir=. -c /dev/null
( cd go && CGO_ENABLED=0 GOFLAGS=-mod=mod go test -v ./... )
