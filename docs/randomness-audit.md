# Audit of randomness use (RQ1)

This document lists every place where the prover draws randomness, says which of them depend on the
number of threads, and describes how each one is derived now.

**Scope:** the PSE halo2 fork in `halo2/` (`halo2_backend` 0.4.0, KZG; GWC and SHPLONK). The fork
has no IPA backend. Method: a search for `rng`, `random(`, `OsRng`, `current_num_threads` and
`HashMap`/`HashSet`, followed by reading the prover's code path.

`bf` = `cs.blinding_factors()`, `n` = 2^k. Paths are relative to `halo2/halo2_backend/src/`.

| # | Phase | Location | Kind | Number of values | Depends on threads? | Status |
|---|---|---|---|---|---|---|
| 1 | 1 | `plonk/prover.rs`, `commit_phase` | Advice blinding rows | `bf + 1` per blinded column | No | Indexed |
| 2 | 1 | same | Advice `Blind` | 1 per blinded column | No | Indexed † |
| 3 | 2 | `plonk/lookup/prover.rs`, `permute_expression_pair` | Permuted input and table rows | `2(bf + 1)` per lookup | No | Indexed |
| 4 | 2 | same file, `lookup_commit_permuted` | `Blind` | 2 per lookup | No | Indexed † |
| 5 | 3 | `plonk/permutation/prover.rs` | Product polynomial rows | `bf` per set | No | Indexed |
| 6 | 3 | same | `Blind` | 1 per set | No | Indexed † |
| 7 | 3 | `plonk/lookup/prover.rs`, `commit_product` | Product rows + `Blind` | `bf` + 1 per lookup | No | Indexed († `Blind` only) |
| 8 | 3 | `plonk/shuffle/prover.rs` | Product rows + `Blind` | `bf` + 1 per shuffle | No | Indexed († `Blind` only) |
| 9 | 4 | `plonk/vanishing/prover.rs`, `commit` | `random_poly` coefficients | `n` | **Yes** (in stock) | Indexed |
| 10 | 4 | same | `Blind` | 1 | No | Indexed † |
| 11 | 5 | same file, `construct` | `Blind`s of the pieces of h | 1 per piece | No | Indexed † |
| 12 | 7 | `poly/kzg/multiopen/{gwc,shplonk}/prover.rs` | | 0 (the `rng` parameter is unused) | No | |

† With KZG, `commit` and `commit_lagrange` ignore the `Blind` argument. These values never reach the
proof bytes.

The "Depends on threads?" column describes the stock code; "Status" describes the code in this
repository.

## Findings

1. **Number 9 is the only place that depends on the thread count.** The stock code drew one sub-seed
   per thread. This changed both the polynomial and the RNG position of every later draw. With KZG
   the later draws (10, 11) do not reach the proof, so the whole observed difference comes from
   `random_poly`.
2. **The other places drew in a fixed order in the stock code.** They were reproducible in an
   uninterrupted run, but continuing from the middle of a phase would have required the internal
   state of the RNG. Now all of them are indexed by position: the prover draws only a 32-byte key
   from the caller's RNG, at the start, and derives every mask from that key, the assigned
   values, a label and the row. The test
   `prover_draws_only_the_key` checks this.
3. **`OsRng` outside the prover:** the use in `kzg/strategy.rs` belongs to batch verification, and
   the one in `ParamsKZG::new` to SRS generation. Neither affects the proof bytes.

## Cost of the derivation

Number 9 is the only place that draws `n` values per proof; the others draw a few rows per column.
Generating the values of that step was measured in alternation with the stock method (one ChaCha20
generator per thread). Apple M1, median of 21 runs:

| k | 1 thread: stock → indexed | 8 threads: stock → indexed |
|---|---|---|
| 14 | 4.38 → 4.71 ms | 1.30 → 1.31 ms |
| 16 | 16.90 → 18.76 ms | 4.45 → 4.80 ms |
| 18 | 55.45 → 60.08 ms | 16.62 → 17.56 ms |
| 20 | 254.86 → 279.51 ms | 90.40 → 95.80 ms |

The difference is between 1% and 11%. The machine was not idle during the measurement; when k = 18
and 20 were repeated, the absolute times changed but the difference was again 8-10%. With 8 threads
the difference at k = 20 is about 6 ms, while a Merkle proof of the same size takes about 32
seconds. Computing the job key and the labels is not included.

Since then the masks are also bound to the assigned values, which means hashing every advice column.
Per column that took 0.34, 0.83, 3.17 and 11.46 ms at k = 14, 16, 18 and 20 with 8 threads (0.89, 3.30,
13.06 and 52.09 ms with one). The Merkle circuit has three advice columns; at k = 18 that is about 10 ms
of a 7 s proof. The example below measures this too.

```bash
cargo run --release -p reprove-halo2 --example derivation_cost
```

## Deviations from the design document

ReProve started from a design document that is not part of this repository. The implementation
differs from it in these points:

- **The job key also covers `vk_digest` and the scheme version.** In the document's definition,
  `K = PRF(seed; pp, x, H(w))`, the circuit entered only `job_id`. Two different circuits with the
  same seed, x and w (or a new version of ReProve in which the labels mean something else) would
  have received the same K and used the same masks on different polynomials.
- **Masks also depend on the assigned values.** Otherwise two runs of a job that assign different values
  would share their masks ([security.md](security.md)).
- **`circuit: u16` was added to the label.** `(phase, kind, column)` takes 48 bits; in a proof for
  several circuits, the same column of two circuits would have received the same mask. The remaining
  16 bits became the circuit index.
- **The key passes through an RNG.** To keep the signature of `create_proof` unchanged, the prover
  does not take K directly; it uses the first 32 bytes of an RNG as its key. That RNG is started
  from a subkey of K, so the result still depends only on K.

## Checking that no mask is used twice

With position-indexed derivation, a wrong label would give two polynomials the same mask and weaken
zero knowledge. With the `audit` feature enabled, the program stops if the same `(label, index)` is
requested a second time:

```bash
cargo test --release -p reprove-halo2 --features audit
```

No repetition was found in proofs for 1 and 3 instances of the test circuit. This is not a proof; it
covers only the circuits that were run.
