#!/bin/bash
# Cuts the power, as far as the disk can tell, after every save of a job, and checks that nothing
# reported as saved is lost and that the job still ends with the same proof.
#
# The checkpoint is on a file system of its own. Shutting that down drops everything that was
# written but not yet synced, as xfstests does. What a real disk does with its own cache is not
# covered. Needs Linux, root (sudo), xfs_io and eatmydata.
# Usage: scripts/power_loss.sh ext4|xfs [k]   (default 14)
set -euo pipefail
fs=$1
k=${2:-14}
cd "$(dirname "$0")/.."
cargo build --release --quiet --locked -p reprove-halo2 --bin resume -p reprove-seed
bin=$PWD/target/release
dir=$(mktemp -d)
mnt=$dir/mnt
mkdir "$mnt"
trap 'sudo umount -q "$mnt" || true; sudo rm -rf "$dir"' EXIT

"$bin/reprove-seed" new "$dir/seed" >/dev/null
prove() { # checkpoint, proof
    "$bin/resume" --seed "$dir/seed" --proof "$2" "$k" 4 "$1"
}
prove "$dir/reference.ckpt" "$dir/reference" 2>"$dir/log" >/dev/null
saves=$(grep -c '^saved' "$dir/log")

# Runs the job until it has reported $1 saves, cuts the power, and resumes from what is left.
# The other arguments are a command to run the job under. Sets `lost`.
round() {
    local wanted=$1 pid commitments parts line reused
    shift
    truncate -s 0 "$dir/disk"
    truncate -s 512M "$dir/disk"
    "mkfs.$fs" -q "$dir/disk"
    sudo mount -o loop "$dir/disk" "$mnt"
    sudo chown "$(id -u)" "$mnt"
    # The empty file system itself should survive.
    sync -f "$mnt"

    "$@" "$bin/resume" --seed "$dir/seed" "$k" 4 "$mnt/job.ckpt" 2>"$dir/log" >/dev/null &
    pid=$!
    while kill -0 "$pid" 2>/dev/null && [ "$(grep -c '^saved' "$dir/log")" -lt "$wanted" ]; do
        sleep 0.005
    done
    sudo xfs_io -x -c shutdown "$mnt"
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    commitments=$(grep -c '^saved Commitments' "$dir/log" || true)
    parts=$(grep -c '^saved QuotientPart' "$dir/log" || true)

    sudo umount "$mnt"
    lost=0
    # A finished job deletes its files, so there may be nothing left to find.
    if [ $((commitments + parts)) -ge "$saves" ]; then
        echo "$fs: finished before the cut"
        return
    fi
    cuts=$((cuts + 1))
    sudo mount -o loop "$dir/disk" "$mnt"
    rm -f "$dir/proof"
    line=$(prove "$mnt/job.ckpt" "$dir/proof" 2>"$dir/resumed")
    sudo umount "$mnt"
    cmp "$dir/reference" "$dir/proof"

    reused=$(sed 's/.* reused=\([0-9]*\) .* quotient_reused=\([0-9]*\) .*/\1 \2/' <<<"$line")
    echo "$fs: reported $commitments commitments and $parts parts, found $reused"
    if [ "${reused% *}" -lt "$commitments" ] || [ "${reused#* }" -lt "$parts" ]; then lost=1; fi
    # An atomic replacement never leaves half a checkpoint, synced or not.
    if [ "$lost" = 0 ] && grep 'not used' "$dir/resumed"; then lost=1; fi
}

cuts=0
for wanted in $(seq 1 $((saves - 1))); do
    round "$wanted"
    [ "$lost" = 0 ] || { echo "a reported save was lost"; exit 1; }
done

[ "$cuts" -ge $((saves / 2)) ] || { echo "only $cuts cuts came in time"; exit 1; }
echo "$fs: nothing lost in $cuts power cuts"

# Without syncs the same check must notice a loss. Otherwise it shows nothing.
echo "control: syncs switched off"
round $((saves / 2)) eatmydata
[ "$lost" = 1 ] || { echo "the control lost nothing"; exit 1; }
