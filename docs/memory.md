# Memory

How much memory the prover needs, what reduced it, and what that costs in time.

Apple M1, 16 GB, 8 threads. The `memory` example counts live allocations of 1 KiB and more; key
generation, freed pages and the file cache are not included. "Ready" is what is held before proving
starts (SRS, proving key and witness); "peak" is the highest value during the proof.

## Merkle membership circuit

SRS in memory:

| k | Before: ready | Before: peak | Now: ready | Now: peak | Change in peak |
|---|---|---|---|---|---|
| 14 | 56.7 MB | 71.8 MB | 10.6 MB | 25.7 MB | -64% |
| 16 | 226.7 MB | 287.1 MB | 42.2 MB | 102.6 MB | -64% |
| 18 | 906.6 MB | 1147.8 MB | 168.4 MB | 409.7 MB | -64% |
| 20 | 3625.5 MB | 4590.3 MB | 672.7 MB | 1637.5 MB | -64% |

Peak when the SRS is read from disk:

| k | Before | Now | Now, relative to keeping the SRS in memory |
|---|---|---|---|
| 14 | 70.0 MB | 23.9 MB | -7% |
| 16 | 278.8 MB | 94.3 MB | -8% |
| 18 | 1114.4 MB | 376.3 MB | -8% |
| 20 | 4456.2 MB | 1503.4 MB | -8% |

## Synthetic test circuit

SRS in memory:

| k | Before: peak | Now: peak | Change in peak |
|---|---|---|---|
| 14 | 40.9 MB | 24.1 MB | -41% |
| 16 | 163.3 MB | 96.1 MB | -41% |
| 18 | 652.5 MB | 384.0 MB | -41% |

## Proof of liabilities

A circuit with five advice columns and a lookup (`liabilities.rs`). It was added after the change below,
so there is no "before":

| k | Ready | Peak, SRS in memory | Peak, SRS read from disk |
|---|---|---|---|
| 14 | 19.0 MB | 43.8 MB | 42.0 MB |
| 16 | 75.7 MB | 174.8 MB | 166.7 MB |

## What changed

In the "before" version, the proving key stored the values of the fixed columns, the permutation
columns and the polynomials l0, l_last and l_active over the extended domain. In the Merkle circuit
that was 11 polynomials of `8 * n * 32` bytes each: 738 MB at k = 18, 81% of the "ready" memory.

Because the quotient is computed coset by coset, these values are no longer stored. The `n` values
needed for a coset are computed from the coefficients in the proving key and released when that part
is finished (`ProvingKey::values_on`). l_last and l_active are computed from shifted copies of l0,
so they need no FFT and no storage of their own.

The proof did not change. Neither did the format of the proving key file: for two circuits (k = 11
and 8), both file formats gave the same file as the previous version, byte for byte. The file is
therefore still large; the extended values are computed while writing and skipped while reading.

## The price

Median proving time at k = 14, run in alternation with the previous version:

| | 1 thread | 8 threads |
|---|---|---|
| Merkle | 1758 → 1951 ms (+11%) | 429 → 477 ms (+11%) |
| Synthetic circuit | 1550 → 1709 ms (+10%) | 424 → 458 ms (+8%) |

The two versions were not measured in alternation at larger k. Measurements from separate sessions
gave 1683 against 1890 ms at k = 16 and 6413 against 7272 ms at k = 18 (+12% and +13%), which
includes the difference between the sessions. For the times of this version see
[resume.md](resume.md).

```bash
cargo run --release -p reprove-halo2 --example memory merkle 14 16 18
```
