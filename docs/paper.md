# ReProve: Reproducible and Resumable Zero-Knowledge Proving

> Working draft. Entries marked **[check]** have not been verified against the cited source.

## Abstract

Zero-knowledge provers run for a long time and get interrupted. Restarting wastes the work done so far, and resuming
is delicate: the blinding values that hide the witness must be neither lost, nor stored in the clear, nor mixed with
fresh ones. We describe ReProve, a change to the PSE halo2 prover (KZG, with SHPLONK or GWC openings) after which a job stopped at any point
finishes with the same proof, byte for byte, as an uninterrupted run. It may continue with another thread count, with
the SRS in memory or on disk and, for the circuits we tested, on another CPU architecture. Every blinding
value is a function of a secret job key and its position, so checkpoints hold no randomness. The proof format and the
verifier are unchanged. On a Poseidon Merkle membership circuit with 2^18 rows, checkpoints add about 2% to the proving time.
Resuming takes 52% of a restart once the quotient polynomial is done and 16% at the very end, but still 86% before the
quotient starts. A TLA+ model of the checkpoint logic holds for all interleavings of two processes with crashes and a
tampered disk, within small bounds.

## 1. Introduction

A prover that is killed today starts over. Ordinary checkpointing does not carry over directly, for two reasons.

1. **Randomness.** By the time a prover stops, blinding values are already part of polynomials and commitments. If a
   resumed run used some old and some new values, or the same values on different polynomials, it could reveal
   relations between them. Storing them instead puts secrets on disk.
2. **Reproducibility.** Stock PSE halo2 gives a different proof for each thread count, even from a fixed seed, so a
   run cannot be repeated on a machine with a different number of cores.

ReProve makes the whole proof a deterministic function of a secret seed and the job's inputs. Resuming is then
repetition with shortcuts: finished work is looked up instead of computed, and the result cannot differ.

Contributions:

- An audit of where the prover uses randomness. Only one of twelve sites depended on the thread count (Section 3).
- Position-indexed derivation of every blinding value, without changing the protocol or the verifier (Section 4).
- Checkpoints after every commitment and every part of the quotient polynomial (Section 5).
- A model-checked description of the checkpoint logic (Section 6).
- Measurements of time and memory, including where resuming does not pay off (Section 7).

## 2. Setting

A job is a seed, public parameters, a circuit, public inputs and a witness. The process may die at any moment and be
started again, elsewhere, or twice at once. Files may be damaged, deleted, rolled back or swapped with another job's.
The seed and the process memory are out of the attacker's reach. Fault injection and side channels are out of scope.

We want: (P1) the same proof for the same job; (P2) independence from threads, memory mode and architecture; (P3) no
randomness on disk; (P4) any number of resumes giving the same proof; (P5) an unchanged verifier; (P6) unusable files
refused, at the cost of time only.

## 3. Randomness in the prover

We searched the prover for every use of its generator ([randomness-audit.md](randomness-audit.md)). Eleven sites draw
values. Ten draw them in a fixed order. The eleventh, the random polynomial of the vanishing argument, takes one sub-seed
per thread and so depends on the thread count. The multi-opening step, the twelfth, draws nothing.

With one seed and 1, 2, 3, 4 and 8 threads, stock halo2 gave five different proofs at each of k = 8, 10 and 12.
ReProve gives one.

## 4. Position-indexed randomness

    K = PRF(seed; version, H(pp), H(vk), H(w), x)
    M = PRF(K'; H(assigned values))
    r = ChaCha20(M, stream = label, block = index) mod p

K' is a key derived from K; no key is used with two algorithms. The mask key M is renewed after each advice phase, over
all values assigned so far, just before they are masked. The label names the phase, the kind of value, the
circuit and the column. The index is the row. Any thread can compute any value at any time. Binding the verifying key
and the scheme version into K keeps two circuits, or two versions of the software, from using the same masks for
different polynomials.

[security.md](security.md) argues that these proofs hide the witness as stock proofs do. The danger in any deterministic
derivation is a job that does not compute the same thing twice, for example because witness generation iterates over a
hash map. If the masks followed from the job's inputs alone, as in earlier versions of ReProve, they would cancel out
between two such proofs; one of our tests detects this from public proofs. Binding M to the assigned values prevents it:
different values get independent masks. The idea is that of deriving a nonce from the message, as in deterministic
signatures.

This covers circuits with a single advice phase. With several, the application must still ensure that a later phase is a
function of the earlier ones, since the earlier columns would otherwise be opened at two points under one mask. Faults
after the assignment are not covered either. As a safety net, ReProve stops when an authentic checkpoint disagrees with
the run and leaves the checkpoint as it is, so that every later run stops too. The file is compared again before each
save, under a lock, so that of two contradicting runs at the same time only one finishes. None of this helps once the
checkpoint is deleted, or if the runs use different paths.

## 5. Checkpoints

**Commitments.** The prover computes its commitments through one interface. We wrap it: each result is stored with a
keyed hash of the committed polynomial. A resumed run repeats witness generation, transforms and transcript, and at each
commitment compares the hash and skips the multi-scalar multiplication. The transcript needs no storage.

**Quotient.** The quotient polynomial is the costliest remaining step. We evaluate it on independent cosets of size n, as
many as the polynomial has pieces of length n. For the Merkle circuit that is five instead of the eight in the usual
power-of-two domain. Each part is kept in its own file, encrypted and bound to the job, the part's number and all
commitments before it.

**Memory.** Because parts are computed one at a time, the proving key no longer needs its polynomials over the extended
domain. They are derived per part and dropped.

**Files.** A separate thread writes the files in order, so the prover does not wait for the disk; a crash loses at most the
few saves still queued. Writes go to a temporary file that is synced and renamed. Checkpoints carry a MAC. A file that is damaged or
belongs to another job is moved aside, and the job starts over.

**SRS on disk.** A commitment made from a damaged SRS file would be wrong and still carry a correct hash, since the hash
covers the polynomial only. The prover therefore compares every block it reads with a checksum taken when the file was
written, and stops on a difference with its checkpoint intact.

## 6. Model

The TLA+ model ([model.md](model.md)) covers opening, extending, saving and rejecting checkpoints, and the quotient
files. Two processes share a path, for one or two jobs. They can be killed between any two steps, and the disk can be
damaged or rolled back. TLC finds no violation of the following within the bounds given there:

- a proof contains only its own job's values;
- every intact checkpoint is a prefix of its job's commitments;
- every process finishes once interruptions stop.

Overwriting the file in place, or dropping both the job check and the hashes, produces counterexamples. Dropping the job
check alone does not: the hashes suffice. The link between model and code is manual.

## 7. Evaluation

Apple M1, 8 threads, 16 GB; medians of three runs. The main circuit proves batched Merkle membership (Poseidon with
circomlib's parameters, depth 20).

**Correctness.** We interrupted jobs after every save and continued with other thread counts, across memory modes, and
between x86-64 and ARM64 in both directions; from two processes at once; from damaged and foreign files; and by killing
a real process repeatedly. The result was always the reference proof. These tests use small
circuits (k = 6 to 11). At k = 16, a job stopped halfway through the quotient on x86-64 or ARM64 Linux and finished on
the other gave the proof made on the M1. A script also killed a k = 17 job every few saves, again with the same proof at
the end. In CI, a file system holding the checkpoint is shut down after every save, dropping all writes not yet synced:
in 18 such cuts each on ext4 and XFS, no reported save was lost. With syncs switched off, all were.

**Time.** Times relative to a restart without checkpoints:

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Proof without checkpoints | 0.50 s | 1.89 s | 7.27 s |
| Overhead of writing checkpoints | +4% | +1% | +2% |
| Interrupted before the quotient | 105% | 82% | 86% |
| Two of five quotient parts done | 82% | 67% | 87% |
| Quotient done | 58% | 46% | 52% |
| Interrupted at the very end | 15% | 15% | 16% |

The numbers carry a few points of noise. The overhead was measured on a later version than the rest: it was 20-22% at
k = 14 while the prover waited for the disk. At k = 18 it is the median of seven runs between -5% and +12%. At k = 20 a proof took 32 s, but the machine was swapping, so we do not draw
conclusions from that run. See [resume.md](resume.md) for all measurements.

An interruption can save at most the share of the run that came before it. Before the quotient that share is 25-31%, and
resuming saves 14-18% at k = 16 and 18: the multi-scalar multiplications are skipped, but witness generation and
transforms are repeated. At k = 14 an early checkpoint saves nothing.

**Randomness.** Filling the random polynomial, the only site that draws n values, takes 1-11% longer than in stock halo2.
At k = 20 with 8 threads that is about 6 ms of a 32 s proof.

**Memory.** Peak memory at k = 20 fell from 4.6 GB to 1.6 GB, and by the same 64% at k = 14, 16 and 18. The price is
time: 11% at k = 14. Streaming the SRS lowers the peak by a further 7-8%.

## 8. Limitations

- One prover and one commitment scheme. Times are for one circuit; the tests add three small ones. No comparison with other resumable provers.
- All times come from one laptop. Architecture independence was tested at k = 8, 11 and 16 only, on
  x86-64 and ARM64.
- Power loss was simulated by shutting a file system down. Disks that report a sync before the data is safe are not
  covered.
- The security argument and the code have not been independently reviewed.

## 9. Related work

- B. Abdolmaleki, M. Campanelli, Q. Dao, S. Mohammadi, N. Roustaeifar, *Resettable Non-Interactive Zero-Knowledge:
  Attacks and Defenses*, [ePrint 2026/1036](https://eprint.iacr.org/2026/1036). Defines strong resettable zero
  knowledge, against adversaries that reset part of the prover's randomness, attacks widely used constructions and gives
  a generic PRF-based defense. This is the closest work: a resumed prover is a prover that was reset. **[check]** We
  know only the abstract and an author's summary; how our derivation relates to the defense is open.
- [hc-stark](https://github.com/logannye/hc-stark), a prover built on Plonky3. Its README describes typed checkpoints
  that preserve the challenger state and tests that compare the bytes of resumed and uninterrupted proofs. It does not
  mention zero knowledge or blinding, which is the part we address. We did not run it.
- M. Ahmadvand, R. Pajnič, C.-L. Chiu, *push0: Scalable and Fault-Tolerant Orchestration for Zero-Knowledge Proof
  Generation*, [arXiv 2602.16338](https://arxiv.org/abs/2602.16338). Schedules proving tasks over many machines and
  loses no task when its dispatchers or collectors crash. It works on whole tasks; we resume inside one.
- [CRIU](https://man.archlinux.org/man/criu.8.en) saves a running process tree to files and restores it. The images hold
  the process's state, for a prover including its witness and randomness, and the restored process is the same program
  with the same threads.
- H. Chen et al., *Using Crash Hoare Logic for Certifying the FSCQ File System*, SOSP 2015, and T. Chajed et al.,
  *Verifying Concurrent, Crash-Safe Systems with Perennial*, SOSP 2019. Machine-checked proofs of crash safety for
  implementations. We only check a model of ours.

## 10. Conclusion

Once randomness depends on position instead of order, resuming a zero-knowledge prover becomes repeating it. That
removes the question of which old and new values may be mixed, at a cost of a few percent for larger circuits. The gain
is substantial only from the quotient on, where most of the run lies behind. What remains open is an independent review
of the security argument, larger circuits, and other provers.
