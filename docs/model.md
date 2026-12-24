# Checkpoint model (TLA+)

`spec/Checkpoint.tla` models opening a checkpoint, computing commitments, saving, and the steps for
the parts of the quotient. TLC, the model checker, tries every ordering at the small sizes given
below.

- Several processes may work on the same path; their jobs may be the same or different.
- A separate thread writes the files: the prover can move on while at most two saves are waiting.
- A process may be killed between any two steps; waiting saves are then lost.
- Someone with access to the disk may damage or delete the file, put back an old checkpoint, or
  replace parts of the quotient.

## What is checked

- **ProofIsRight:** only the right values of a job enter its proof.
- **CheckpointIsRight:** every undamaged checkpoint is a prefix of its own job's commitments.
- **EveryoneFinishes:** once interruptions and tampering stop, every process finishes.
- **ProgressIsKept:** with a single job and an honest disk, no saved commitment is lost, even if two
  processes run together.

## Results

3 commitments (2 of them before the quotient), 2 parts of the quotient:

| Configuration | Scope | Expected | Distinct states |
|---|---|---|---|
| Safety | 2 processes, 2 jobs, 2 interruptions, 2 acts of tampering | Passes | 6,193,944 |
| Liveness | 2 processes, 2 jobs, 1 interruption, 1 act of tampering | Passes | 217,746 |
| Progress | 2 processes, 1 job, 3 interruptions | Passes | 4,116 |
| NoAtomicSave | The file is written in place | **Fails:** an interruption erases saved progress | |
| NoJobCheck | The job id is not checked | Passes: the tags are enough on their own | 9,348 |
| NoChecks | Neither the job id nor the tags are checked | **Fails:** another job's commitment enters the proof | |

All came out as expected. The two configurations that must fail show that the model can detect these
problems.

## What the model does not say

- The match between the code and the model was established by hand; nothing checks it automatically.
- The results hold for the sizes above. They are not a proof for larger ones.
- Cryptography is assumed to be perfect, renaming to be atomic and durable, and a recomputed value to
  be the same as before. The tests and CI examine the last assumption.
- Write errors, such as a full disk, and seed files are not in the model.

## A known race

A rejected file is moved to `.rejected.<unique>` in a step separate from reading it. If another
process writes a valid checkpoint in between, that one is moved instead. The process that moved it
looks at the file again: if it belongs to its own job, it takes over the contents and saves them
back. If it belongs to another job, it stays aside; that job writes its file again as it goes on, but
if it is interrupted at exactly that moment it has to recompute its progress. The model shows that
this does not corrupt a proof. Even so, use separate paths for different jobs.

```bash
spec/check.sh tla2tools.jar   # TLA+ 1.7.4, needs Java
```
