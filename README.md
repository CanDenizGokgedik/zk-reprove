# zk-reprove

Crash-safe, resumable zero-knowledge proving. Same proof, wherever it stops.

ReProve aims to let a halo2 prover stop at any point and continue on another machine, with a
different thread count or memory mode, and still produce a byte-identical proof. Blinding
randomness is never stored: it is re-derived from a secret seed. The protocol, the proof format
and the verifier stay unchanged.

> **Status: early research prototype. Resume is not implemented yet.** The code has not been
> audited. Do not use it in production.

## What works today

Stock PSE halo2 produces a different proof for each thread count, even with a fixed seed. The
cause is the vanishing argument's random polynomial, which is seeded per thread. Here every
blinding value depends only on a key, a label and its position.

| k | Distinct proofs across 1, 2, 3, 4 and 8 threads: stock | zk-reprove |
|---|---|---|
| 8 | 5 | 1 |
| 10 | 5 | 1 |
| 12 | 5 | 1 |

All of these proofs verify. This was measured with one test circuit on an Apple M1; see
[docs/e1-results.md](docs/e1-results.md) for the scope and limits.

## Roadmap

- [x] Audit of randomness use in the prover ([docs/randomness-audit.md](docs/randomness-audit.md))
- [x] Proofs independent of the thread count
- [x] Position-indexed derivation for every blinding site
- [ ] Checkpoints at phase boundaries, and resume
- [ ] Same proof across in-memory and streaming modes, and across x86-64 and ARM64
- [ ] TLA+ model of the checkpoint state machine
- [ ] Cost measurements on realistic circuits

## Usage

```bash
cargo test --release
cargo test --release -p reprove-halo2 --features audit   # no mask is used twice
cargo run --release -p reprove-halo2 --example determinism
```

## Layout

| Path | Contents |
|---|---|
| `crates/reprove-rand` | Job key and position-indexed randomness |
| `crates/reprove-halo2` | Test circuit and experiments |
| `halo2` | PSE halo2 with snark-stream's streaming changes, plus the patch below |
| `halo2-stream` | Streaming support from snark-stream |
| `patches` | The change ReProve makes to the halo2 fork |

The documents in `docs` are in Turkish.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your
option. `halo2` and `halo2-stream` keep their own copyright notices and license files.
