# E1: independence from the thread count

The question: does the same job give the same proof, byte for byte, whatever the number of threads?

**Setup:** Apple M1 (8 cores), macOS, Rust 1.90, release build. **Circuit:** a single test circuit
with two-phase advice, a lookup, a permutation (including public input) and a shuffle. One seed;
k = 8, 10, 12; 1, 2, 3, 4 and 8 threads; each combination run twice.

| k | Stock: distinct proofs | zk-reprove: distinct proofs | Verified (in both cases) |
|---|---|---|---|
| 8 | 5 | **1** | 10/10 |
| 10 | 5 | **1** | 10/10 |
| 12 | 5 | **1** | 10/10 |

The proofs were verified with the fork's unmodified verifier code. The `e1_threads` test also tries
300 threads at k = 8 (more threads than rows).

The new hashes equal none of the stock hashes, and are not expected to: the same seed goes through a
different derivation.

**x86-64 (E4):** CI checks the pinned proof hash of three circuits (k = 8, 9 and 11) on Linux x86-64
and ARM64. For those at k = 8 and 11, the job is also interrupted after every save on one architecture and
continued on the other, in both directions; each time the result must equal that machine's own
uninterrupted proof. At k = 16 a Merkle job is handed over once, in the middle of the quotient, and
the result is compared with a pinned proof produced on an Apple M1.

**Not shown in this document:** k > 12, and cost. For streaming (E3) and cost see
[resume.md](resume.md). The Merkle membership circuit was tried only at k = 11, with 1, 2, 3 and 8
threads (always the same proof), and the proof of liabilities only at k = 9, with 1, 3 and 8. A proof for several circuits was tried only at k = 8, with 2
circuits and 1 or 8 threads. Times were not measured under controlled conditions.

```bash
cargo run --release -p reprove-halo2 --example determinism
```
