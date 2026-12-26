# Checkpoints and resume

How a job is saved while it runs, how it continues after an interruption, how this was tested, and
what it costs and saves.

## How it works

The in-memory KZG prover computes its commitments in order, through the MSM engine (`MsmAccel`).
Because masks are indexed by position, the input of the n-th call is the same in every run of the
same job. `ResumableMsm` wraps this engine:

1. After computing a commitment, it adds it to the checkpoint. A separate thread replaces the file
   atomically; the prover does not wait for the disk.
2. When a job continues, the prover runs from the beginning; witness, masks, polynomials and
   transcript are derived again.
3. At the n-th call, the polynomial's tag (a keyed hash) is computed again. If it equals the recorded
   one, the MSM is skipped. If not, the job stops (see below).

The commitments needed no change to the halo2 prover. Nor does the transcript have to be saved: since
the commitments are the same, the transcript comes out the same by itself.

### Writing on a separate thread

A single thread writes the saves in order. At most one save waits in the queue; if the queue is full,
the prover waits. A sudden interruption loses at most the saves being written, waiting in the queue
and waiting to enter it; the checkpoint on disk is always an older but valid prefix.
`prove_resumable` returns only after everything has been written to disk. A waiting part of the
quotient takes `32 n` bytes.

### Streaming SRS

`stream_srs` moves the SRS to files. In this mode the engine does not compute the MSM, but it is still
asked about every commitment (the `MsmAccel::commitment` hook). The scalars are the same in both
modes, and so are the tags: a job interrupted in one mode can continue in the other. The digest of the
SRS that enters the job key is taken once, before the SRS leaves memory; otherwise the two modes would
have different keys and therefore different proofs.

While the files are written, a digest (BLAKE2b) of every block is kept in memory, and it is compared
at every read. If a file is damaged, truncated or changed, a wrong commitment is never computed: the
job stops with `Error::Srs`. The checkpoint stays good; once the file is repaired, the job continues
where it stopped.

### The quotient, part by part

After the commitments, the most expensive step is the quotient polynomial h(X). It used to be computed
in one piece and started over if interrupted. Now it is split into independent parts:

- The extended domain is a union of cosets of size `n`. Row rotations stay within a coset, so each
  coset can be computed on its own with FFTs of size `n` (`evaluate_h_part`).
- X^n is constant on a coset. There h(X) = h_0(X) + X^n h_1(X) + ... reduces to a polynomial of degree
  less than n. A quotient with `d` pieces is determined by `d` cosets; the coefficients are found with
  a small Vandermonde system (`quotient_from_parts`).
- The size of the extended domain must be a power of 2, so the stock code may compute more cosets than
  needed. The Merkle circuit needs 5 cosets instead of 8. The synthetic test circuit needs 4 either
  way, so nothing is gained there.

The proof does not change. Both circuits (k = 14, 16) gave the same hashes as the previous version,
and the two separate quotient paths of snark-stream gave the same coefficients at k = 10.

Each part is stored in a file of its own through the `MsmAccel::cached` hook
(`<name>.<job>.quotient.<part>`). It is derived from the witness and therefore encrypted with
XChaCha20-Poly1305; the key is derived from K, and every write uses a new random nonce.

The file is bound to the job (through the key), to its part number and to all tags so far (as
associated data). A file left over from another state, belonging to another part, or damaged does not
open, and only that part is computed again. This differs from the design document's rule "compare with
the recomputed value": the value is not recomputed; instead, the inputs that determine it are checked
to be the same.

Once the proof is stored safely, `discard_checkpoint` deletes all files of the job, including
temporary files left by killed runs. It does not touch the files of another job on the same path.

A tag that does not match shows that an earlier run of the same job committed to a different
polynomial, possibly with the same masks. The job stops with `Error::Diverged` and the checkpoint is left as it
is ([security.md](security.md)).

## What is in the checkpoint file

`magic | version | job_id | count | (tag, commitment)* | MAC`. There is no seed, witness, mask or
polynomial. The commitments are part of the proof anyway. `job_id`, the MAC key and the tag key are
derived from the job key K; a checkpoint is therefore rejected if the seed, circuit, input, witness or
scheme version differs.

If another process running the same job is further ahead, its checkpoint is kept.

A rejected file is not deleted but moved aside as `<name>.rejected.<unique>`, and the job starts over.
If the checkpoint cannot be written, the proof is still completed and the first error is reported in
`save_error`. Later saves are still attempted; each contains all commitments so far, so a short disk
failure loses no progress.

**Differences from the design document:** keyed BLAKE2b instead of HMAC-SHA256; a save after every
commitment instead of at phase boundaries.

## Tests (k = 8)

E1 and E2 were also run on the Merkle circuit at k = 11 and on a proof of liabilities (hashing combined
with a lookup) at k = 9, with the same result. The times below do not include that third circuit; it has
not been timed on an idle machine yet.

| Experiment | What was tried | Result |
|---|---|---|
| E1 + E2 | Interrupt after every commitment and every part of the quotient; continue with 2, 4 or 8 threads | Always the reference proof |
| E3 | Interrupt after every save; continue memory → streaming, streaming → memory and streaming → streaming | Reference proof |
| Streaming | SRS files deleted while the checkpoint is complete | Reference proof; the SRS was never read |
| E5 | Two simultaneous resumes from the same file | Two identical proofs |
| E6 | Another seed, another circuit, a damaged file, a newer version, half a file | All rejected; the job finished from the start |
| E6 | In a small file, damage every byte and truncate at every length | All rejected |
| Quotient | A damaged or deleted part, a deleted checkpoint, another job on the same path | Reference proof; only that part was computed again |
| Random | 40 scenarios (k = 6): two jobs on the same path; random interruptions, thread counts and memory modes; files damaged, deleted, swapped and replaced by older ones | Always the reference proof |
| E7 | Kill the real process repeatedly with `SIGKILL`, changing the thread count | Reference proof |

The random test caught two deliberately added bugs (not binding a quotient file to its position, not
checking the MAC) within the first 20 scenarios.

`scripts/kill_and_resume.sh` does the same at a larger size. At k = 17, a job killed every few saves
and continued with a different thread count each time gave the same file as the uninterrupted proof
(this does not run in CI).

`SIGKILL` tests the death of a process. A power failure also loses writes that have not reached the
disk. `scripts/power_loss.sh` imitates this by shutting down the checkpoint's file system while the
job runs. In CI, none of 18 cuts each on ext4 and XFS lost a save that had been reported. With `fsync`
disabled, the same experiment lost all saves. Disks that report data as written before it is safe are
out of scope.

## Cost and savings

Apple M1, 8 threads, median of three runs. The "resume" percentages are relative to starting over
without a checkpoint. The value in parentheses is roughly how far into the run the interruption came.
Measured version: `7b66292`.

### Merkle membership circuit

Batched membership in a tree of 20 levels: secret identities and paths, one public root. The hash is
Poseidon with the same parameters as circomlib (BN254, 8 + 57 rounds), checked against a published
test vector. There are 12 commitments and 5 parts of the quotient.

| | k = 14 | k = 16 | k = 18 | k = 20 † |
|---|---|---|---|---|
| Memberships | 11 | 46 | 186 | 745 |
| Quotient files, total | 2.6 MB | 10.5 MB | 41.9 MB | 167.8 MB |
| Without a checkpoint | 500 ms | 1890 ms | 7272 ms | 31966 ms |
| Writing checkpoints | +30% | +5% | +8% | +1% |
| Resume before the quotient (25-31%) | 105% | 82% | 86% | 81% |
| Resume with 1/5 parts ready (33-39%) | 103% | 74% | 84% | 90% |
| Resume with 2/5 parts ready (40-48%) | 82% | 67% | 87% | 72% |
| Resume with 5/5 parts ready (63-74%) | 58% | 46% | 52% | 47% |
| Resume at the very end | 15% | 15% | 16% | 25% |

† The k = 20 measurement is noisy: during it, swap grew from 1.9 GB to 4.5 GB and the load average
reached 23. The 1% overhead is therefore not reliable. The other columns also vary by a few points, as
2/5 parts looking slower than 1/5 at k = 18 shows.

After this measurement, computing the tags was spread over the cores (blocks of 4096 coefficients;
checkpoint format 2). At k = 18, computing one tag went from 13.8 ms to 2.6 ms, and resuming at the
very end from 1090 ms to 995 ms (best of alternating runs). The times in the table were not measured
again. Checkpoints in the old format are rejected and the job starts over.

Then file writing moved to a separate thread. Overhead in alternating runs of the two versions:

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Prover waits for the disk | +20-22% | +0-9% | +2-7% |
| Separate thread | +4-5% | +1-2% | median +2% |

At k = 18, seven runs of the new version ranged from -5% to +12% (five of them from +0.6% to +2.3%).
The other columns have two (k = 16) or three runs per version.

### Synthetic test circuit

A circuit with all arguments (lookup, shuffle, two phases): 15 commitments, 4 parts of the quotient.
Only k = 18 was measured: 6878 ms without a checkpoint, +7% when writing checkpoints, 33.6 MB of
files.

| Interrupted | Resume |
|---|---|
| Before the quotient (35%) | 86% |
| 1/4 parts ready (45%) | 79% |
| 2/4 parts ready (54%) | 82% |
| 4/4 parts ready (71%) | 60% |
| At the very end | 28% |

### Streaming SRS (Merkle)

The SRS is not kept in memory; for every commitment it is read from disk in blocks of 65536 points.
Percentages are relative to starting over in streaming mode.

| | k = 14 | k = 16 |
|---|---|---|
| Without a checkpoint | 1113 ms | 3395 ms |
| Writing checkpoints | +7% | +11% |
| Resume before the quotient (29-34%) | 68% | 82% |
| Resume with 1/5 parts ready (35-38%) | 70% | 73% |
| Resume with 2/5 parts ready (42%) | 69% | 66% |
| Resume with 5/5 parts ready (53-62%) | 56% | 53% |
| Resume at the very end | 7% | 8% |

In the same session, the k = 16 proof with the SRS in memory took 1890 ms; streaming is about 80%
slower. Since commitments cost more here, skipping all of them also saves more.

### Interpretation

- **The real saving comes after the quotient.** Once the quotient is finished, about half of the time
  of starting over is enough; at the very end, about a sixth at k = 14-18. In the middle of the
  quotient the saving generally grows, but it is close to the measurement noise.
- **The saving before the quotient is limited.** Only the MSMs are skipped; the FFTs and the product
  polynomials are repeated. At k = 14, resuming from such an interruption is no faster than starting
  over (103-105%).
- **The overhead is now small:** 4-5% at k = 14 and about 2% at k = 16 and 18. The overheads in the
  larger tables belong to the older version.

### Effect of the split on proving time

Without a checkpoint, 8 threads, run in alternation with the previous version (`bbd65ff`):

| | k = 14 | k = 16 |
|---|---|---|
| Merkle (5 cosets instead of 8) | 8% shorter | 12% shorter |
| Synthetic circuit (4 cosets either way) | 4% longer | inconclusive, noisy measurement |

```bash
cargo run --release -p reprove-halo2 --example resume_cost
cargo run --release -p reprove-halo2 --example resume_cost merkle 14 16 18
```

## Limits

- The streaming SRS was tried only on small circuits (tests at k = 8 and 11, timings at k = 14 and
  16); on the Merkle circuit it reduces peak memory by only 7-8% ([memory.md](memory.md)).
- If the SRS is in memory, or its files were written by another process (`streaming_params`), its
  contents are not checked. A commitment corrupted during the computation enters the checkpoint with a
  correct tag, and the resulting proof does not verify. `prove` and `prove_resumable` verify every
  proof before returning it and withhold a wrong one with `Error::Invalid`. The checkpoint then has to
  be deleted (`discard_checkpoint`) and the job started over with a new seed.
- If snark-stream's `SS_OOC_REPLACE` quotient path is used, parts of the quotient are not saved and
  intermediate values are written to disk unencrypted. ReProve does not enable this path.
- The quotient files take `d * n * 32` bytes in total: about 168 MB for the Merkle circuit at k = 20.
  Someone who obtains the seed and can guess the witness can also open them ([seed.md](seed.md)).
