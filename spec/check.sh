#!/bin/sh
# Checks the model with TLC. Usage: spec/check.sh <path to tla2tools.jar>
# The configurations named No* switch protections off; two of them must fail.
set -eu
jar=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
spec=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$spec"/*.tla "$spec"/*.cfg "$work"
cd "$work"

check() { # configuration, TLC exit code (0: holds, 12: invariant violated, 13: property violated)
    code=0
    java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -config "$1.cfg" Checkpoint.tla \
        >"$1.out" 2>&1 || code=$?
    if [ "$code" -ne "$2" ]; then
        cat "$1.out"
        echo "$1: expected exit code $2, got $code"
        exit 1
    fi
    echo "$1: as expected ($(grep 'distinct states found' "$1.out" | tail -1))"
}

check Progress 0
check NoAtomicSave 13
check NoJobCheck 0
check NoChecks 12
check Liveness 0
check Safety 0
