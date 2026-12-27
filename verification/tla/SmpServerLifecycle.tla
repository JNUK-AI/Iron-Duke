------------------------ MODULE SmpServerLifecycle ------------------------
\* Models 4-worker SMP ReadShared, CommitExclusive, and CheckpointFlush exclusion
\* across DispatchStatus outcomes and supervised server restart.

EXTENDS Naturals

CONSTANTS Workers, MaxGen

VARIABLES
    readers,
    writer,
    flushing,
    mounted,
    gen,
    lastStatus

\* LockRank domain: None, ReadShared, CommitExclusive, CheckpointFlush
\* DispatchStatus domain: Ok, InvalidArgs, LockOrderViolation, Busy, NotMounted
DispatchStatuses == {"Ok", "InvalidArgs", "LockOrderViolation", "Busy", "NotMounted"}

vars == <<readers, writer, flushing, mounted, gen, lastStatus>>

Init ==
    /\ readers = 0
    /\ writer = FALSE
    /\ flushing = FALSE
    /\ mounted = TRUE
    /\ gen = 1
    /\ lastStatus = "Ok"

StartRead ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers < Workers
    /\ readers' = readers + 1
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<writer, flushing, mounted, gen>>

FinishRead ==
    /\ readers > 0
    /\ readers' = readers - 1
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<writer, flushing, mounted, gen>>

StartCommit ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers = 0
    /\ gen < MaxGen
    /\ writer' = TRUE
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, flushing, mounted, gen>>

StartCheckpointFlush ==
    /\ mounted
    /\ writer
    /\ ~flushing
    /\ readers = 0
    /\ flushing' = TRUE
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, writer, mounted, gen>>

FinishCheckpointFlush ==
    /\ flushing
    /\ flushing' = FALSE
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, writer, mounted, gen>>

FinishCommit ==
    /\ writer
    /\ ~flushing
    /\ writer' = FALSE
    /\ gen' = gen + 1
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, flushing, mounted>>

RejectUnmounted ==
    /\ ~mounted
    /\ lastStatus' = "NotMounted"
    /\ UNCHANGED <<readers, writer, flushing, mounted, gen>>

RejectBusy ==
    /\ mounted
    /\ (writer \/ flushing)
    /\ lastStatus' = "Busy"
    /\ UNCHANGED <<readers, writer, flushing, mounted, gen>>

ShutdownOrCrash ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers = 0
    /\ mounted' = FALSE
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, writer, flushing, gen>>

RestartRecover ==
    /\ ~mounted
    /\ mounted' = TRUE
    /\ lastStatus' = "Ok"
    /\ UNCHANGED <<readers, writer, flushing, gen>>

Next ==
    \/ StartRead
    \/ FinishRead
    \/ StartCommit
    \/ StartCheckpointFlush
    \/ FinishCheckpointFlush
    \/ FinishCommit
    \/ RejectUnmounted
    \/ RejectBusy
    \/ ShutdownOrCrash
    \/ RestartRecover

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ readers \in 0..Workers
    /\ writer \in BOOLEAN
    /\ flushing \in BOOLEAN
    /\ mounted \in BOOLEAN
    /\ gen \in 1..MaxGen
    /\ lastStatus \in DispatchStatuses

ReadWriteExclusive ==
    (writer \/ flushing) => (readers = 0)

FlushRequiresCommit ==
    flushing => writer

GenerationPositive ==
    gen >= 1

=============================================================================
