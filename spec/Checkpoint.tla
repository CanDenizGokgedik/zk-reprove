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
    Queue,           \* saves that can wait for the disk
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
    queue,      \* saves the process has not written yet, oldest first
    crashes, tampers

vars == <<file, parts, written, pc, job, mem, used, queue, crashes, tampers>>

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
    /\ queue = [p \in Procs |-> <<>>]
    /\ crashes = 0
    /\ tampers = 0

-----------------------------------------------------------------------------
Go(p, to) == pc' = [pc EXCEPT ![p] = to]

\* A save is a whole checkpoint, or the number of a quotient part.
Enqueue(p, save) == queue' = [queue EXCEPT ![p] = Append(@, save)]
HasRoom(p) == Len(queue[p]) < Queue

Usable(p) == file.kind = "ckpt" /\ (CheckJob => file.job = job[p])

(* Checkpoint::open. Moving a rejected file aside is a separate step: another  *)
(* process may have replaced the file in between.                              *)
Open(p) ==
    /\ pc[p] = "idle"
    /\ LET ok == Usable(p)
       IN  /\ mem' = [mem EXCEPT ![p] = IF ok THEN file.entries ELSE <<>>]
           /\ Go(p, IF ok \/ file = None THEN "run" ELSE "reject")
    /\ UNCHANGED <<file, parts, written, job, used, queue, crashes, tampers>>

(* Checkpoint::set_aside. If the moved file turns out usable, it is saved back. *)
Reject(p) ==
    /\ pc[p] = "reject"
    /\ file' = None
    /\ mem' = [mem EXCEPT ![p] = IF Usable(p) THEN file.entries ELSE <<>>]
    /\ IF Usable(p) THEN Enqueue(p, Ckpt(job[p], file.entries)) ELSE UNCHANGED queue
    /\ Go(p, "run")
    /\ UNCHANGED <<parts, written, job, used, crashes, tampers>>

Use(p, value) == used' = [used EXCEPT ![p] = Append(@, value)]

(* ResumableMsm::next_commitment. A wrong tag stops the job for good. *)
Commit(p) ==
    LET s == Len(used[p]) + 1
        i == CommitmentOf(s)
    IN  /\ pc[p] = "run"
        /\ s <= Steps
        /\ ~IsPart(s)
        /\ IF i > Len(mem[p])
           THEN LET entries == Append(mem[p], Entry(job[p], i))
                IN  /\ HasRoom(p)
                    /\ mem' = [mem EXCEPT ![p] = entries]
                    /\ Use(p, Value(job[p], i))
                    /\ Enqueue(p, Ckpt(job[p], entries))
                    /\ UNCHANGED pc
           ELSE IF CheckTag => mem[p][i].tag = <<job[p], i>>
           THEN /\ Use(p, mem[p][i].value)
                /\ UNCHANGED <<mem, queue, pc>>
           ELSE /\ Go(p, "stopped")
                /\ UNCHANGED <<mem, used, queue>>
        /\ UNCHANGED <<file, parts, written, job, crashes, tampers>>

(* write_saves, the writing thread. It writes a temporary file and renames it.  *)
(* Without AtomicSave the checkpoint is overwritten in place, so it is          *)
(* incomplete for a while. A longer checkpoint of the same job is kept.         *)
Ahead(p, save) ==
    file.kind = "ckpt" /\ file.job = job[p] /\ Len(file.entries) > Len(save.entries)

Write(p) ==
    /\ queue[p] /= <<>>
    /\ LET save == Head(queue[p])
           done == queue' = [queue EXCEPT ![p] = Tail(@)]
       IN  CASE save.kind = "part" ->
                  /\ done
                  /\ parts' = [parts EXCEPT ![job[p]][save.n] = PartValueFile(job[p], save.n)]
                  /\ UNCHANGED <<file, written>>
             [] save.kind = "ckpt" /\ Ahead(p, save) ->
                  /\ done
                  /\ UNCHANGED <<file, parts, written>>
             [] save.kind = "ckpt" /\ ~Ahead(p, save) /\ ~AtomicSave ->
                  /\ file' = Garbage
                  /\ queue' = [queue EXCEPT ![p][1] = [kind |-> "half", ckpt |-> save]]
                  /\ UNCHANGED <<parts, written>>
             [] OTHER ->
                  /\ done
                  /\ file' = IF save.kind = "half" THEN save.ckpt ELSE save
                  /\ written' = written \cup {file'}
                  /\ UNCHANGED parts
    /\ UNCHANGED <<pc, job, mem, used, crashes, tampers>>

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
                /\ UNCHANGED queue
           ELSE /\ HasRoom(p)
                /\ Use(p, PartValue(job[p], n))
                /\ Enqueue(p, [kind |-> "part", n |-> n])
        /\ UNCHANGED <<file, parts, written, pc, job, mem, crashes, tampers>>

(* The proof is handed over once everything is on disk.                        *)
Finish(p) ==
    /\ pc[p] = "run"
    /\ Len(used[p]) = Steps
    /\ queue[p] = <<>>
    /\ Go(p, "done")
    /\ UNCHANGED <<file, parts, written, job, mem, used, queue, crashes, tampers>>

Run(p) == Open(p) \/ Reject(p) \/ Commit(p) \/ Part(p) \/ Write(p) \/ Finish(p)

Crash(p) ==
    /\ pc[p] \notin {"idle", "done", "stopped"}
    /\ crashes < MaxCrashes
    /\ crashes' = crashes + 1
    /\ Go(p, "idle")
    /\ mem' = [mem EXCEPT ![p] = <<>>]
    /\ used' = [used EXCEPT ![p] = <<>>]
    /\ queue' = [queue EXCEPT ![p] = <<>>]
    /\ UNCHANGED <<file, parts, written, job, tampers>>

Tamper ==
    /\ tampers < MaxTampers
    /\ tampers' = tampers + 1
    /\ \/ /\ file' \in {None, Garbage} \cup written
          /\ UNCHANGED parts
       \/ \E j, k \in Jobs, n, m \in 1..Parts :
             /\ parts' \in {[parts EXCEPT ![j][n] = f] : f \in {None, Garbage, parts[k][m]}}
             /\ UNCHANGED file
    /\ UNCHANGED <<written, pc, job, mem, used, queue, crashes>>

Done == (\A p \in Procs : pc[p] \in {"done", "stopped"} /\ queue[p] = <<>>) /\ UNCHANGED vars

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

(* Saved commitments are not lost. Holds for one job on an honest disk.         *)
Saved(f) == IF f.kind = "ckpt" THEN Len(f.entries) ELSE 0
ProgressIsKept == [][Saved(file') >= Saved(file)]_vars
=============================================================================
