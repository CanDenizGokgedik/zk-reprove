#!/bin/sh
# Proves the test circuit twice: once undisturbed, and once killed with SIGKILL after every few
# saves and resumed with another thread count. Both proofs must be the same file.
# Usage: scripts/kill_and_resume.sh [k]   (default 17)
set -eu
k=${1:-17}
cd "$(dirname "$0")/.."
cargo build --release --quiet -p reprove-halo2 --bin resume -p reprove-seed
bin=$PWD/target/release
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

"$bin/reprove-seed" new "$dir/seed" >/dev/null
"$bin/resume" --seed "$dir/seed" --proof "$dir/reference" "$k" 8 "$dir/reference.ckpt" 2>/dev/null

kills=0
for threads in 8 3 6 1 8 5 2 7 4 8 6 3 8; do
    "$bin/resume" --seed "$dir/seed" --proof "$dir/proof" "$k" "$threads" "$dir/job.ckpt" \
        2>"$dir/log" &
    pid=$!
    # The last round runs to the end.
    limit=$((2 + kills % 3))
    [ "$kills" -lt 12 ] || limit=1000
    while kill -0 "$pid" 2>/dev/null && [ "$(grep -c saved "$dir/log")" -lt "$limit" ]; do
        sleep 0.05
    done
    kill -9 "$pid" 2>/dev/null || true
    if wait "$pid" 2>/dev/null; then break; fi
    kills=$((kills + 1))
    echo "kill $kills: $threads threads, $(grep saved "$dir/log" | tail -1)"
done

cmp "$dir/reference" "$dir/proof"
echo "same proof after $kills kills"
