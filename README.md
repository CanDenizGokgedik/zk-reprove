# zk-reprove

Crash-safe, resumable zero-knowledge proving. Same proof, wherever it stops.

A zero-knowledge proof convinces someone that a statement is true without revealing the secret behind
it. Computing one can take minutes or hours and a lot of memory. If the machine crashes, runs out of
memory or is taken away halfway, the work so far is normally lost.

ReProve changes the [PSE halo2](https://github.com/privacy-scaling-explorations/halo2) prover so that a
job can stop at any point and continue later: after a crash, with a different number of threads, with
less memory, or on another machine. The finished proof is **byte for byte the same** as if nothing had
happened. The protocol, the proof format and the verifier stay unchanged.

> **Status: early research prototype.** Resume works for the KZG prover, but saves
> little for interruptions in roughly the first third of the run. The code has not been audited. Do
> not use it in production.

## Why this is not just "save and load"

A prover hides the secret by mixing in random values, called masks. That makes saving its state
delicate:

- **Storing the masks** puts secrets on disk.
- **Drawing new masks after a restart** can leave old and new values in one proof, or the same masks on
  different data, and either can leak information about the secret.
- **Repeating the run** does not help either: stock halo2 gives a different proof for each thread
  count, even from a fixed seed.

## How it works

1. **Masks are computed, not drawn.** Each one is a function of a secret job key and its position in
   the proof. The key depends on a secret seed and on all inputs of the job, so masks never need to be
   stored and come out the same everywhere. They also depend on the values they hide: if a faulty
   program computes other values the second time, it gets other masks.
2. **Finished work is saved.** A small checkpoint is written after every commitment. The parts of the
   quotient polynomial, the most expensive step after the commitments, go to encrypted files.
3. **Resuming is repeating with shortcuts.** The prover runs from the start, but looks up expensive
   results that are already there. Before using one, it checks that it belongs to exactly this
   computation.
4. **When in doubt, it does not guess.** Damaged or foreign files are set aside and the work is done
   again. If the same job computes something different from last time, it stops with an error, because
   continuing could weaken the secrecy of the witness.

## What works today

### The same proof for any number of threads

Stock PSE halo2 produces a different proof for each thread count, even with a fixed seed. The
cause is the vanishing argument's random polynomial, which is seeded per thread. Here every
blinding value depends only on the job, a label and its position.

| k | Distinct proofs across 1, 2, 3, 4 and 8 threads: stock | zk-reprove |
|---|---|---|
| 8 | 5 | 1 |
| 10 | 5 | 1 |
| 12 | 5 | 1 |

All of these proofs verify. This was measured with one test circuit on an Apple M1; see
[docs/e1-results.md](docs/e1-results.md) for the scope and limits.

### Resume

A checkpoint (about 1 KB here) is written after every commitment, and the quotient polynomial is
computed in independent parts, each kept in an encrypted file. In our tests, a run that is killed at any
point, even repeatedly and with a different thread count each time, ends with the reference proof.

Measured on a batched Merkle membership circuit (Poseidon with circomlib's parameters, depth 20;
11, 46 and 186 memberships), 8 threads, Apple M1. The first row is the extra time for saving. The
others give the time to finish after an interruption as a share of starting over: 50% means half the
time, and above 100% resuming is slower.

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Overhead of writing checkpoints | +4% | +1% | +2% |
| Interrupted 25-31% into the run, before the quotient | 105% | 82% | 86% |
| Interrupted 40-45% into the run, 2 of 5 quotient parts saved | 82% | 67% | 87% |
| Interrupted 63-69% into the run, quotient just finished | 58% | 46% | 52% |
| Interrupted at the very end | 15% | 15% | 16% |

Savings before the quotient are limited, because only the commitments are skipped there; small
jobs may gain nothing. Expect a few points of noise in these numbers;
the overhead was measured later than the rest. See
[docs/resume.md](docs/resume.md) for the design, the tests and the limits.

## Using it with your own circuit

`reprove_halo2::prover::Job` proves any halo2 circuit over BN254 (KZG, SHPLONK; for GWC
openings use `Job::with_multiopen`). Nothing is on crates.io; take all crates from this repository,
including halo2 itself:

```toml
[dependencies]
reprove-halo2 = { git = "https://github.com/CanDenizGokgedik/zk-reprove" }
reprove-checkpoint = { git = "https://github.com/CanDenizGokgedik/zk-reprove" }
reprove-seed = { git = "https://github.com/CanDenizGokgedik/zk-reprove" }
halo2_proofs = { git = "https://github.com/CanDenizGokgedik/zk-reprove" }
halo2curves = { version = "0.7.0", default-features = false }
```

```rust
let seed = reprove_seed::load("job.seed".as_ref())?;
let digest = params_digest(&params); // while the SRS is in memory
let job = Job::new(&params, &digest, &pk, &circuits, &instances, &secret_inputs, &seed);

// Killed at any point, the same call continues where it stopped. It returns only proofs that verify.
let run = job.prove_resumable("job.ckpt".as_ref(), |_| {})?;
reprove_checkpoint::write_file("job.proof".as_ref(), &run.proof)?;
job.discard_checkpoint("job.ckpt".as_ref())?;
```

`secret_inputs` stands for the witness, and witness generation must be deterministic: otherwise the job
cannot be resumed and, in circuits with several advice phases, two proofs of it could leak information
([docs/security.md](docs/security.md)). Use a new seed for each job.
[`own_circuit.rs`](crates/reprove-halo2/examples/own_circuit.rs) is a complete program. Proving
keys come from the halo2 fork in this repository. The interface may still change.

## Experiments

```bash
cargo test --release
cargo test --release -p reprove-halo2 --features audit   # no mask is used twice
cargo run --release -p reprove-halo2 --example determinism

# Kill the last command at any point and run it again to resume.
cargo run --release -p reprove-seed -- new /tmp/job.seed
cargo run --release -p reprove-halo2 --bin resume -- \
  --seed /tmp/job.seed --proof /tmp/job.proof 16 8 /tmp/job.ckpt
```

`scripts/kill_and_resume.sh` kills a larger job again and again and compares the proofs.
`scripts/power_loss.sh` (Linux, root) does so with simulated power cuts; CI runs it on ext4 and XFS.

## Layout

| Path | Contents |
|---|---|
| `crates/reprove-rand` | Job key and position-indexed randomness |
| `crates/reprove-checkpoint` | Checkpoint format, encrypted cache and atomic writes |
| `crates/reprove-seed` | Seed files and the `reprove-seed` command |
| `crates/reprove-halo2` | Library interface, resumable MSM engine, test circuits, experiments |
| `halo2` | PSE halo2 with snark-stream's streaming changes, plus the patch below |
| `halo2-stream` | Streaming support from snark-stream, with checksums added |
| `scripts` | Kill-and-resume check at a larger size, power loss check |
| `spec` | TLA+ model of checkpoint and resume |
| `patches` | The change ReProve makes to the halo2 fork |

## Documentation

| Document | What it answers |
|---|---|
| [paper.md](docs/paper.md) | The whole project in one text (working draft) |
| [security.md](docs/security.md) | Why derived masks and resuming should not weaken zero knowledge, and under which assumptions |
| [resume.md](docs/resume.md) | How checkpoints work, how they were tested, what they cost and save |
| [seed.md](docs/seed.md) | How to create, move and delete the secret seed |
| [memory.md](docs/memory.md) | How much memory proving takes |
| [randomness-audit.md](docs/randomness-audit.md) | Where halo2 uses randomness |
| [e1-results.md](docs/e1-results.md) | Independence from the thread count and the CPU architecture |
| [model.md](docs/model.md) | What the TLA+ model checks and what it leaves out |

The security argument has not been reviewed by anyone independent. If you know halo2 or applied
cryptography, a critical reading of [security.md](docs/security.md) is the most useful contribution;
please open an issue with what you find.

## Done so far

- [x] Audit of randomness use in the prover ([docs/randomness-audit.md](docs/randomness-audit.md))
- [x] Proofs independent of the thread count
- [x] Position-indexed derivation for every blinding site
- [x] Checkpoints and resume that skip finished commitments
- [x] Encrypted cache for the quotient
- [x] Realistic circuits: Poseidon Merkle membership, and a proof of liabilities (secret balances behind a
  public commitment add up to a public total, and none is negative)
- [x] Resume in the middle of the quotient
- [x] Resume with the SRS streamed from disk, and across in-memory and streaming modes
- [x] Same proof on x86-64 and ARM64, checked in CI on three small circuits
- [x] Resume on the other architecture, from every save, in both directions (checked in CI)
- [x] Seed files: creation, access checks, passphrase-protected copies ([docs/seed.md](docs/seed.md))
- [x] TLA+ model of the checkpoint state machine ([docs/model.md](docs/model.md))
- [x] Library interface for circuits of your own
- [x] Written security argument, not yet reviewed ([docs/security.md](docs/security.md))
- [x] Time and memory measurements up to k = 20 ([docs/memory.md](docs/memory.md))
- [x] Less memory: the proving key's extended cosets are computed on demand (peak for a Merkle batch
  at k = 20: 4.6 GB before, 1.6 GB now)

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your
option. `halo2` and `halo2-stream` keep their own copyright notices and license files.
