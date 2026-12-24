# Security argument

This document argues that derived masks and resuming do not weaken zero knowledge. It is a written
argument; it has been neither machine-checked nor independently reviewed. Reviews are welcome: the
steps most worth attacking are assumptions 4 and 6 and the section on interruption.

Notation: `pp` is the SRS, `vk` the verifying key, `x` the public inputs, `w` the witness and `p` the
order of the BN254 scalar field. A *mask* is a random value that hides the witness in a polynomial. A
*tag* is a keyed hash of a polynomial, stored next to its commitment in the checkpoint.

## Derivation

```text
K  = BLAKE2b(key = seed; version, digest of pp, digest of vk, H(w), x)
K' = first 32 bytes of ChaCha20(K, stream = SequentialRng)
r  = ChaCha20(K', stream = label, block = index) mod p        one field element from 64 bytes
```

The checkpoint keys (the `job_id`, MAC, tag and quotient keys) are derived from K with keyed BLAKE2b
under separate purpose names.

## Assumptions

1. The seed is 32 bytes, uniformly distributed and secret.
2. Keyed BLAKE2b is a PRF; unkeyed BLAKE2b is collision resistant.
3. The output of ChaCha20 at distinct (stream, block) positions is indistinguishable from random.
4. K is used as a key both in ChaCha20 and in BLAKE2b. That the two remain secure together under the
   same key is a separate assumption; it does not follow from 2 and 3.
5. A stock halo2 proof hides the witness when its masks are uniformly random.
6. **`witness_bytes` determines every secret value the circuit assigns.** The author of the circuit
   has to ensure this.

## A single proof

We proceed by replacing one thing at a time; at no step can the attacker see a difference:

1. K is replaced by independent random keys for different job inputs (assumption 2). The inputs of two
   different jobs never have the same encoding: the only field of variable length is x, and it comes
   last. x contains all public input columns of all circuits, together with the length of every list.
   Two proofs opened with GWC and with SHPLONK are separate jobs.
2. K' and the checkpoint keys are replaced by independent random values (2, 3, 4).
3. Every r is replaced by 64 uniformly random bytes mod p (3). This requires that no (label, index)
   is used twice. Labels are packed into 64 bits without collisions; the `audit` feature looks for
   repetitions in the circuits that are run.
4. Reducing 512 bits modulo the 254-bit p leaves a bias of at most 2^-258 per value.

In the end the proof is distributed like a stock proof with independent random masks, and assumption
5 applies.

Reading in a different order, or from different threads, changes nothing: the elements of the same
sequence are read in another order.

## Interruption and resume

Under assumption 6, all prover messages and challenges are determined by the inputs of the job and K.
Every run, interrupted or not, is therefore a prefix of **the same** transcript. It cannot happen
that two different polynomials appear with the same mask, or two different challenges for the same
commitment. The number of resumes gives the attacker no new equations.

Someone who sees the checkpoint learns:

- **The commitments.** They are in the proof anyway. For an unfinished job, a prefix of the proof is
  visible.
- **The tags, `job_id` and MAC.** These are outputs of keyed hashes and look random without the key.
- **The quotient files.** They are encrypted with XChaCha20-Poly1305. Their size and number reveal
  the size of the circuit.
- **Repetition of a job.** Jobs with the same seed and the same inputs give the same proof and the
  same `job_id`, so it is visible that they are the same.

## If assumption 6 fails

If witness generation is not deterministic (a `HashMap` whose order changes, a random value drawn
inside the circuit), K stays the same but the polynomials change. The same masks are then used on
different polynomials, and someone who sees the output of both runs can compute information about
their difference. A hardware fault can lead to the same situation.

A tag that does not match, in a checkpoint whose MAC is valid, shows exactly this. The prover then
stops with `Error::Diverged` and leaves the checkpoint untouched, so every later run stops as well.
The job must be done again from the start with a new seed.

Before every save, the checkpoint on disk is also read and compared: if two processes running at the
same time compute different things, only one of them finishes. The directory is locked briefly for
this; on file systems without lock support, two saves made at exactly the same time can miss each
other.

Divergence is not noticed if there is no checkpoint, if it was deleted, or if the two processes use
different paths. This check is a safety net and does not replace assumption 6.

## Out of scope

- A leaked seed: see [seed.md](seed.md).
- An attacker who can read the memory of the process, side channels, deliberate fault injection.
- An exact correspondence with the compiler in ePrint 2026/1036. This argument does not use that
  paper's theorem; the comparison remains to be done.
