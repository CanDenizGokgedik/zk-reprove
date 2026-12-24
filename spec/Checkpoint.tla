----------------------------- MODULE Checkpoint -----------------------------
(* Checkpoint and resume in ReProve: crates/reprove-checkpoint and             *)
(* crates/reprove-halo2/src/resume.rs.                                         *)
(*                                                                            *)
(* Several processes may prove at the same checkpoint path, for the same or    *)
(* for different jobs. Each can be killed between any two steps. Someone with  *)
(* access to the disk can damage files, delete them, or put back old ones.     *)
(*                                                                            *)
(* Assumed, not checked: cryptography is perfect, a rename is atomic and       *)
(* durable, and computing a step again gives the same value (the tests cover   *)
(* that one).                                                                  *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Procs, Jobs,
    Commitments,     \* number of commitments in a proof
    Before,          \* how many of them precede the quotient
    Parts,           \* number of quotient parts
    MaxCrashes, MaxTampers,
    \* Protections, switched off to show what each one is for.
    AtomicSave, CheckJob, CheckTag

ASSUME Before \in 0..Commitments

VARIABLES
    file,       \* the checkpoint
    parts,      \* parts[j][n]: the file of quotient part n of job j
    written,    \* every intact checkpoint there has ever been
    pc, job,
    mem,        \* the process's copy of the entries
    used,       \* the values that went into the proof so far, in order
    crashes, tampers

vars == <<file, parts, written, pc, job, mem, used, crashes, tampers>>

None == [kind |-> "none"]
Garbage == [kind |-> "garbage"]
Ckpt(j, entries) == [kind |-> "ckpt", job |-> j, entries |-> entries]

\* The value of commitment i, or of quotient part n, in job j.
Value(j, i) == <<"commitment", j, i>>
PartValue(j, n) == <<"part", j, n>>
PartValueFile(j, n) == [kind |-> "part", value |-> PartValue(j, n)]
Entry(j, i) == [tag |-> <<j, i>>, value |-> Value(j, i)]

Steps == Commitments + Parts
\* What the prover computes in step s.
IsPart(s) == s > Before /\ s <= Before + Parts
PartOf(s) == s - Before
CommitmentOf(s) == IF s <= Before THEN s ELSE s - Parts
Right(j, s) == IF IsPart(s) THEN PartValue(j, PartOf(s)) ELSE Value(j, CommitmentOf(s))

Init ==
    /\ file = None
    /\ parts = [j \in Jobs |-> [n \in 1..Parts |-> None]]
    /\ written = {}
    /\ pc = [p \in Procs |-> "idle"]
    /\ job \in [Procs -> Jobs]
    /\ mem = [p \in Procs |-> <<>>]
    /\ used = [p \in Procs |-> <<>>]
    /\ crashes = 0
    /\ tampers = 0

-----------------------------------------------------------------------------
Go(p, to) == pc' = [pc EXCEPT ![p] = to]

Usable(p) == file.kind = "ckpt" /\ (CheckJob => file.job = job[p])

(* Checkpoint::open. Moving a rejected file aside is a separate step: another  *)
(* process may have replaced the file in between.                              *)
Open(p) ==
    /\ pc[p] = "idle"
    /\ LET ok == Usable(p)
       IN  /\ mem' = [mem EXCEPT ![p] = IF ok THEN file.entries ELSE <<>>]
           /\ Go(p, IF ok \/ file = None THEN "run" ELSE "reject")
    /\ UNCHANGED <<file, parts, written, job, used, crashes, tampers>>

(* Checkpoint::set_aside. If the moved file turns out usable, it is saved back. *)
Reject(p) ==
    /\ pc[p] = "reject"
    /\ file' = None
    /\ mem' = [mem EXCEPT ![p] = IF Usable(p) THEN file.entries ELSE <<>>]
    /\ Go(p, IF Usable(p) THEN "save" ELSE "run")
    /\ UNCHANGED <<parts, written, job, used, crashes, tampers>>

Use(p, value) == used' = [used EXCEPT ![p] = Append(@, value)]

(* ResumableMsm::next_commitment *)
Commit(p) ==
    LET s == Len(used[p]) + 1
        i == CommitmentOf(s)
    IN  /\ pc[p] = "run"
        /\ s <= Steps
        /\ ~IsPart(s)
        /\ IF i <= Len(mem[p]) /\ (CheckTag => mem[p][i].tag = <<job[p], i>>)
           THEN /\ Use(p, mem[p][i].value)
                /\ UNCHANGED <<mem, pc>>
           ELSE /\ mem' = [mem EXCEPT ![p] =
                              Append(SubSeq(@, 1, i - 1), Entry(job[p], i))]
                /\ Use(p, Value(job[p], i))
                /\ Go(p, "save")
        /\ UNCHANGED <<file, parts, written, job, crashes, tampers>>

(* Checkpoint::save: write a temporary file, then rename it. Without AtomicSave *)
(* the file is overwritten in place, so it is incomplete for a while.          *)
Overwrite(p) ==
    /\ ~AtomicSave
    /\ pc[p] = "save"
    /\ file' = Garbage
    /\ Go(p, "saving")
    /\ UNCHANGED <<parts, written, job, mem, used, crashes, tampers>>

Save(p) ==
    /\ pc[p] = IF AtomicSave THEN "save" ELSE "saving"
    /\ file' = Ckpt(job[p], mem[p])
    /\ written' = written \cup {file'}
    /\ Go(p, "run")
    /\ UNCHANGED <<parts, job, mem, used, crashes, tampers>>

(* ResumableMsm::cached. A part opens only under its own job and number.       *)
Part(p) ==
    LET s == Len(used[p]) + 1
        n == PartOf(s)
        f == parts[job[p]][n]
    IN  /\ pc[p] = "run"
        /\ s <= Steps
        /\ IsPart(s)
        /\ IF f = PartValueFile(job[p], n)
           THEN /\ Use(p, f.value)
                /\ UNCHANGED parts
           ELSE /\ Use(p, PartValue(job[p], n))
                /\ parts' = [parts EXCEPT ![job[p]][n] = PartValueFile(job[p], n)]
        /\ UNCHANGED <<file, written, pc, job, mem, crashes, tampers>>

Finish(p) ==
    /\ pc[p] = "run"
    /\ Len(used[p]) = Steps
    /\ Go(p, "done")
    /\ UNCHANGED <<file, parts, written, job, mem, used, crashes, tampers>>

Run(p) == Open(p) \/ Reject(p) \/ Commit(p) \/ Overwrite(p) \/ Save(p) \/ Part(p) \/ Finish(p)

Crash(p) ==
    /\ pc[p] \notin {"idle", "done"}
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ Go(p, "idle")
    /\ mem' = [mem EXCEPT ![p] = <<>>]
    /\ used' = [used EXCEPT ![p] = <<>>]
    /\ UNCHANGED <<file, parts, written, job, tampers>>

Tamper ==
    /\ tampers < MaxTampers
    /\ tampers' = tampers + 1
    /\ \/ /\ file' \in {None, Garbage} \cup written
          /\ UNCHANGED parts
       \/ \E j, k \in Jobs, n, m \in 1..Parts :
             /\ parts' \in {[parts EXCEPT ![j][n] = f] : f \in {None, Garbage, parts[k][m]}}
             /\ UNCHANGED file
    /\ UNCHANGED <<written, pc, job, mem, used, crashes>>

Done == (\A p \in Procs : pc[p] = "done") /\ UNCHANGED vars

Next == Tamper \/ Done \/ \E p \in Procs : Run(p) \/ Crash(p)

Spec == Init /\ [][Next]_vars /\ \A p \in Procs : WF_vars(Run(p))

-----------------------------------------------------------------------------
(* Whatever happened before, a proof is made of exactly its own job's values.  *)
ProofIsRight ==
    \A p \in Procs : \A s \in 1..Len(used[p]) : used[p][s] = Right(job[p], s)

(* An intact checkpoint is a prefix of its job's commitments.                  *)
CheckpointIsRight ==
    file.kind = "ckpt" =>
        /\ Len(file.entries) <= Commitments
        /\ \A i \in 1..Len(file.entries) : file.entries[i] = Entry(file.job, i)

(* Once crashes and tampering stop, every process finishes.                    *)
EveryoneFinishes == <>(\A p \in Procs : pc[p] = "done")

(* Saved commitments are not lost. Holds for one process on an honest disk.    *)
Saved(f) == IF f.kind = "ckpt" THEN Len(f.entries) ELSE 0
ProgressIsKept == [][Saved(file') >= Saved(file)]_vars
=============================================================================
