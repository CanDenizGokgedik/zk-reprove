# The seed

Every mask is derived from a secret seed: `K = PRF(seed; version, pp, vk, H(w), x)`. Continuing an
interrupted job needs the same seed. The `reprove-seed` command creates, stores and moves it.

```bash
cargo build --release -p reprove-seed
reprove-seed new job.seed                    # create a random seed
reprove-seed protect job.seed job.seed.enc   # make a passphrase-encrypted copy
reprove-seed unprotect job.seed.enc job.seed # open it on the other machine
reprove-seed id job.seed                     # do two machines hold the same seed?
```

## What happens if the seed leaks?

A digest of the witness also enters K, so the seed alone does not give K. But someone who can
**guess** the witness can compute K for each guess and compare it with the proof, or with the
`job_id` in a checkpoint. If the witness is one of a few possibilities (a vote, an age, a person
from a known list), a leaked seed ends its secrecy. As long as the seed is secret, this comparison
cannot be made.

Therefore:

- **Create a new seed for every job.** A leak then affects only that job.
- **Delete the seed and the checkpoint files once the proof is stored safely.** SSDs and backups may
  keep deleted data; disk encryption reduces this risk.
- **Using the same seed for another job does not repeat masks**, because K depends on all inputs of
  the job. If all inputs are the same, so is the proof, and it is visible that the two proofs belong
  to the same job.

Losing the seed does not invalidate a proof. An unfinished job starts over with a new seed.

## Files

| | Seed file | Protected copy |
|---|---|---|
| Contents | The seed in the clear, with a checksum | Encrypted with XChaCha20-Poly1305 |
| Access | Owner only (0600); refused if others can access it | Passphrase |
| Use | On the machine that runs the prover | For transport and backup |

- The seed comes from the operating system's generator. An existing file is never overwritten.
- The passphrase key is derived with Argon2id (64 MiB, 3 passes). The parameters are tied to the
  version, so a file cannot ask for weaker ones. A passphrase must have at least 12 characters;
  length alone does not make it strong.
- The passphrase is asked for only on the terminal and never given on the command line.
- `id` is a keyed 8-byte digest of the seed. It reveals nothing useful about a randomly generated
  seed.

## Limits

- Access permissions are checked only on Unix, and ACLs are not examined. Programs running as the
  same user can read the seed.
- The seed and K are in memory while proving. An attacker who can read the memory of the process is
  out of scope.
- The seed cannot be kept in a hardware key or a secrets vault (HSM, KMS).
- Moving and protecting the witness is the caller's responsibility.
